
const crypto = require("crypto");

const SUPABASE_URL = "https://mmgaycwwfcpvupcmzybk.supabase.co";
const SUPABASE_KEY = "sb_publishable_t0YRg6Jh3pHMMCEr5L1CZA_fr9vkoan";
const ADMIN_EMAIL = "fiqriauriel2@gmail.com";

function base64url(data) {
  return Buffer.from(JSON.stringify(data)).toString("base64url");
}

async function getGoogleToken() {
  const email = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL;
  const rawKey = process.env.GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY;
  const key = (rawKey || "").replace(/\\n/g, "\n");

  if (!email || !key) {
    throw new Error("Google service account environment variables are missing");
  }

  const now = Math.floor(Date.now() / 1000);

  const header = base64url({
    alg: "RS256",
    typ: "JWT"
  });

  const claim = base64url({
    iss: email,
    scope: "https://www.googleapis.com/auth/drive",
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now
  });

  const unsigned = `${header}.${claim}`;

  const signature = crypto
    .createSign("RSA-SHA256")
    .update(unsigned)
    .sign(key, "base64url");

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: `${unsigned}.${signature}`
      })
    }
  );

  const text = await response.text();

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("Google authentication returned an invalid response");
  }

  if (!response.ok) {
    throw new Error(
      data.error_description ||
      data.error?.message ||
      JSON.stringify(data)
    );
  }

  if (!data.access_token) {
    throw new Error("Google access token was not returned");
  }

  return data.access_token;
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const auth = req.headers.authorization || "";
    const accessToken = auth.replace(/^Bearer\s+/i, "");

    if (!accessToken) {
      return res.status(401).json({
        error: "Login required"
      });
    }

    const userResponse = await fetch(
      `${SUPABASE_URL}/auth/v1/user`,
      {
        headers: {
          apikey: SUPABASE_KEY,
          Authorization: `Bearer ${accessToken}`
        }
      }
    );

    const user = await userResponse.json();

    if (!userResponse.ok || user.email !== ADMIN_EMAIL) {
      return res.status(403).json({
        error: "Access denied"
      });
    }

    const body =
      typeof req.body === "string"
        ? JSON.parse(req.body)
        : req.body;

    const { image, mimeType, fileName } = body || {};

    if (!image || !mimeType || !fileName) {
      return res.status(400).json({
        error: "Incomplete image data"
      });
    }

    const folderId = process.env.GOOGLE_DRIVE_FOLDER_ID;

    if (!folderId) {
      throw new Error("Google Drive folder ID is missing");
    }

    const token = await getGoogleToken();

    const boundary = "karzkajet_boundary";
    const fileBuffer = Buffer.from(image, "base64");

    const metadata = {
      name: fileName,
      parents: [folderId]
    };

    const uploadBody = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\n` +
        `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
        `${JSON.stringify(metadata)}\r\n` +
        `--${boundary}\r\n` +
        `Content-Type: ${mimeType}\r\n\r\n`
      ),
      fileBuffer,
      Buffer.from(`\r\n--${boundary}--`)
    ]);

    const upload = await fetch(
      "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": `multipart/related; boundary=${boundary}`
        },
        body: uploadBody
      }
    );

    const uploadText = await upload.text();

    let result;
    try {
      result = JSON.parse(uploadText);
    } catch {
      throw new Error("Google Drive returned an invalid response");
    }

    if (!upload.ok) {
      throw new Error(
        result.error?.message ||
        JSON.stringify(result)
      );
    }

    if (!result.id) {
      throw new Error("Google Drive did not return a file ID");
    }

    const permission = await fetch(
      `https://www.googleapis.com/drive/v3/files/${result.id}/permissions`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          role: "reader",
          type: "anyone"
        })
      }
    );

    if (!permission.ok) {
      const permissionError = await permission.text();
      throw new Error(
        `Drive permission failed: ${permissionError}`
      );
    }

    return res.status(200).json({
      success: true,
      url: `https://drive.google.com/uc?export=view&id=${result.id}`
    });

  } catch (error) {
    console.error("UPLOAD ERROR:", error);

    return res.status(500).json({
      error: error.message || "Internal server error"
    });
  }
};
