# HappySecret client

Encrypt and decrypt HappySecret links locally. Node.js 22+ required; no dependencies.

Run on demand using the complete `npx --yes --package=https://your-host/client/<hash>.tgz happysecret ...` command displayed by your HappySecret website. The Go server embeds and serves this package, so registry publication is optional.

- `happysecret create --server https://your-host --expires 1h --views 1 < secret.txt` reads stdin, uploads only ciphertext, and prints a sharing link.
- `happysecret get 'https://your-host/s/<id>#<key>'` spends one view and prints the decrypted text.

Never retry retrieval automatically. A failed response or decryption may use a view. Treat full links, command arguments, tool logs, and decrypted stdout as sensitive. Use HTTPS; HTTP is accepted only for loopback development. There is no independent security audit.

To publish later, choose an available npm package name and update package.json before publishing this directory. A build does not publish anything.
