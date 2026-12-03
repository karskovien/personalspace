const crypto = require("crypto");

const SUPABASE_URL = "https://mmgaycwwfcpvupcmzybk.supabase.co";
const SUPABASE_KEY = "sb_publishable_t0YRg6Jh3pHMMCEr5L1CZA_fr9vkoan";
const ADMIN_EMAIL = "fiqriauriel2@gmail.com";

function base64url(data) {
  return Buffer.from(JSON.stringify(data)).toString("base64url");
}

async function getGoogleToken() {
  const email = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL;
  const key = process.env.GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY.replace(/\\n/g, "\n");
  const now = Math.floor(Date.now() / 1000);

  const header = base64url({ alg: "RS256", typ: "JWT" });
  const claim = base64url({
    iss: email,
    scope: "https://www.googleapis.com/auth/drive",
    aud: "https://oauth2.googleapis.com/token",
    exp: now + 3600,
    iat: now
  });

  const unsigned = `${header}.${claim}`;
  const signature = crypto.createSign("RSA-SHA256")
    .update(unsigned)
    .sign(key, "base64url");

  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${unsigned}.${signature}`
    })
  });

  const data = await response.json();
  if (!response.ok) throw new Error("Google authentication failed");
  return data.access_token;
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const auth = req.headers.authorization || "";
    const accessToken = auth.replace(/^Bearer\s+/i, "");

    if (!accessToken) {
      return res.status(401).json({ error: "Login required" });
    }

    const userResponse = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${accessToken}`
      }
    });

    const user = await userResponse.json();

    if (!userResponse.ok || user.email !== ADMIN_EMAIL) {
      return res.status(403).json({ error: "Access denied" });
    }

    const { image, mimeType, fileName } =
      typeof req.body === "string" ? JSON.parse(req.body) : req.body;

    if (!image || !mimeType || !fileName) {
      return res.status(400).json({ error: "Incomplete image data" });
    }

    const token = await getGoogleToken();
    const boundary = "karzkajet_boundary";
    const fileBuffer = Buffer.from(image, "base64");

    const metadata = {
      name: fileName,
      parents: [process.env.GOOGLE_DRIVE_FOLDER_ID]
    };

    const body = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
        `--${boundary}\r\nContent-Type: ${mimeType}\r\n\r\n`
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
        body
      }
    );

    const result = await upload.json();
    if (!upload.ok) throw new Error("Drive upload failed");

    await fetch(
      `https://www.googleapis.com/drive/v3/files/${result.id}/permissions`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ role: "reader", type: "anyone" })
      }
    );

    return res.status(200).json({
      success: true,
      url: `https://drive.google.com/uc?export=view&id=${result.id}`
    });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
};
