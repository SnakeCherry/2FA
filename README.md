# 2FA

2FA binary - plug in secret, get the code on my computer, so no need to have my phone nearby.


## Quick start

1. Copy the example environment file from the repository root:

   ```sh
   cp .env.example .env
   chmod 600 .env
   ```

2. Add your Base32 2FA secret to `.env` (not the full QR code URI):

   ```dotenv
   TOTP_SECRET=
   ```

3. Build and run from the repository root:

   ```sh
   mkdir -p build/out
   (cd src && go build -o ../build/out/2FA .)
   ./build/out/2FA
   ```

   Alternatively, to run directly from `src`, place your `.env` in `src` and run `go run .`.

The program reads `.env` from the current working directory and generates a six-digit SHA-1 TOTP code with a 30-second period. The `.env` file contains your secret in plaintext; keep it private and never commit or share it. The QR reader is retained as a separate package, but is not used by the default CLI.


NOTE: THIS DEFEATS THE PURPOSE OF TWO-FACTOR AUTHENTICATION SO IT IS DONE AT YOUR OWN RISK. I JUST MADE IT FOR BLACKBOARD since convenience > consequence for that specific use-case.
