alert("JS Connected");

let rsaKeyPair;
let publicKeyData;

// ===============================
// Generate Digital Signature
// ===============================
async function generateSignature() {

    const file = document.getElementById("fileInput").files[0];
    const sender = document.getElementById("sender").value;
    const receiver = document.getElementById("receiver").value;

    if (!file) {
        document.getElementById("result").className =
            "mt-4 alert alert-danger text-center";

        document.getElementById("result").innerHTML =
            "❌ Please choose a document first.";

        return;
    }

    // Read File
    const buffer = await file.arrayBuffer();

    // SHA-256 Hash
    const hashBuffer = await crypto.subtle.digest(
        "SHA-256",
        buffer
    );

    const hashArray = Array.from(new Uint8Array(hashBuffer));

    const hash = hashArray
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");

    // Generate RSA Key Pair
    rsaKeyPair = await crypto.subtle.generateKey(
        {
            name: "RSA-PSS",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["sign", "verify"]
    );

    // Sign the Hash
    const signature = await crypto.subtle.sign(
        {
            name: "RSA-PSS",
            saltLength: 32
        },
        rsaKeyPair.privateKey,
        new TextEncoder().encode(hash)
    );

    // Convert Signature to Hex
    const signatureText = Array.from(
        new Uint8Array(signature)
    )
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");

    // Export Public Key
    publicKeyData = await crypto.subtle.exportKey(
        "jwk",
        rsaKeyPair.publicKey
    );
        // -------------------------------
    // Download Public Key
    // -------------------------------
    const publicKeyBlob = new Blob(
        [JSON.stringify(publicKeyData)],
        {
            type: "application/json"
        }
    );

    const publicKeyLink = document.createElement("a");

    publicKeyLink.href =
        URL.createObjectURL(publicKeyBlob);

    publicKeyLink.download =
        "publickey.json";

    publicKeyLink.click();

    // -------------------------------
    // Download Signature
    // -------------------------------
    const signatureBlob = new Blob(
        [signatureText],
        {
            type: "text/plain"
        }
    );

    const signatureLink = document.createElement("a");

    signatureLink.href =
        URL.createObjectURL(signatureBlob);

    signatureLink.download =
        "signature.txt";

    signatureLink.click();

    // -------------------------------
    // Show Success Message
    // -------------------------------
    document.getElementById("result").className =

        "mt-4 alert alert-success text-center";

    document.getElementById("result").innerHTML = `

        <h3>🔐 RSA Signature Generated Successfully!</h3>

        <p><b>Sender:</b> ${sender}</p>

        <p><b>Receiver:</b> ${receiver}</p>

        <p><b>File:</b> ${file.name}</p>

        <p><b>Algorithm:</b> RSA-PSS + SHA-256</p>

        <p><b>Status:</b> Signature Created ✅</p>

    `;


}
// ===============================
// Verify Digital Signature
// ===============================
async function verifyDocument() {

    const file = document.getElementById("fileInput").files[0];
    const signatureFile = document.getElementById("signatureFile").files[0];
    const publicKeyFile = document.getElementById("publicKeyFile").files[0];

    const sender = document.getElementById("sender").value;
    const receiver = document.getElementById("receiver").value;

    if (!file) {
        document.getElementById("result").className =
            "mt-4 alert alert-danger text-center";

        document.getElementById("result").innerHTML =
            "❌ Please choose a document first.";

        return;
    }

    if (!signatureFile) {
        document.getElementById("result").className =
            "mt-4 alert alert-danger text-center";

        document.getElementById("result").innerHTML =
            "❌ Please choose signature file.";

        return;
    }

    if (!publicKeyFile) {
        document.getElementById("result").className =
            "mt-4 alert alert-danger text-center";

        document.getElementById("result").innerHTML =
            "❌ Please choose public key file.";

        return;
    }

    try {

        // Read Signature
        const signatureText = await signatureFile.text();

        // Read File
        const buffer = await file.arrayBuffer();

        // Create SHA-256 Hash
        const hashBuffer = await crypto.subtle.digest(
            "SHA-256",
            buffer
        );

        const hashArray = Array.from(new Uint8Array(hashBuffer));

        const hash = hashArray
            .map(b => b.toString(16).padStart(2, "0"))
            .join("");

        // Read Public Key
        const publicKeyText = await publicKeyFile.text();

        const publicKey = await crypto.subtle.importKey(
            "jwk",
            JSON.parse(publicKeyText),
            {
                name: "RSA-PSS",
                hash: "SHA-256"
            },
            false,
            ["verify"]
        );

        // Convert Signature Hex -> Bytes
        const signatureBytes = new Uint8Array(
            signatureText.match(/.{1,2}/g).map(byte =>
                parseInt(byte, 16)
            )
        );

        // Verify Signature
        const verified = await crypto.subtle.verify(
            {
                name: "RSA-PSS",
                saltLength: 32
            },
            publicKey,
            signatureBytes,
            new TextEncoder().encode(hash)
        );

        if (verified) {

            document.getElementById("result").className =
                "mt-4 alert alert-success text-center";

            document.getElementById("result").innerHTML = `
                <h3>✅ DOCUMENT VERIFIED</h3>
                <p><b>Sender:</b> ${sender}</p>
                <p><b>Receiver:</b> ${receiver}</p>
                <p><b>File:</b> ${file.name}</p>
                <p><b>Algorithm:</b> RSA-PSS + SHA-256</p>
                <p><b>Status:</b> VERIFIED ✅</p>
            `;

        } else {

            document.getElementById("result").className =
                "mt-4 alert alert-danger text-center";

            document.getElementById("result").innerHTML = `
                <h3>❌ DOCUMENT TAMPERED</h3>
                <p>Hash Mismatch Detected</p>
                <p>Signature Verification Failed</p>
                <p><b>Status:</b> FAILED ❌</p>
            `;
        }

    } catch (error) {

        console.error(error);

        document.getElementById("result").className =
            "mt-4 alert alert-danger text-center";

        document.getElementById("result").innerHTML = `
            <h3>⚠ Verification Error</h3>
            <p>${error.message}</p>
        `;
    }
}