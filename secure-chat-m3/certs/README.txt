Put your HTTPS certificate files here:

  key.pem    (private key, NEVER commit it)
  cert.pem   (certificate)

When both files exist, "npm start" runs the server on https://localhost:3000

Create a self-signed certificate (valid 365 days) with OpenSSL.
Run this from the project folder (Git Bash on Windows already has openssl):

  openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=localhost"

The browser will warn that the certificate is not trusted, because you
signed it yourself. Click "Advanced" then "Proceed to localhost".
