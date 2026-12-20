# Examples for Swift Security Expert

These examples are for developers running their own tools. The plugin does not run them.

## Signing on a macOS runner

Use a trusted revision on a disposable GitHub-hosted runner. Configure the three [GitHub Actions secrets](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications) for the base64-encoded signing identity, its import password and the temporary keychain password. Replace the scheme and test plan with your project’s names. Simulator-only tests usually need no signing identity. Keep the import step for jobs that require signing.

```yaml
name: iOS CI
on: workflow_dispatch
jobs:
  test:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v5
      - name: Create temporary keychain
        env:
          BUILD_CERTIFICATE_BASE64: ${{ secrets.BUILD_CERTIFICATE_BASE64 }}
          P12_PASSWORD: ${{ secrets.P12_PASSWORD }}
          KEYCHAIN_PASSWORD: ${{ secrets.KEYCHAIN_PASSWORD }}
        run: |
          KEYCHAIN_PATH=$RUNNER_TEMP/app-signing.keychain-db
          security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN_PATH"
          security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
          security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN_PATH"
          security list-keychains -d user -s "$KEYCHAIN_PATH"
          # Import cert + CRITICAL partition list step
          printf '%s' "$BUILD_CERTIFICATE_BASE64" | base64 --decode -o "$RUNNER_TEMP/cert.p12"
          security import "$RUNNER_TEMP/cert.p12" -P "$P12_PASSWORD" \
            -T /usr/bin/codesign -t cert -f pkcs12 -k "$KEYCHAIN_PATH"
          security set-key-partition-list -S apple-tool:,apple: \
            -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN_PATH"
      - name: Run simulator-safe tests
        run: |
          xcodebuild test -scheme MyApp \
            -destination 'platform=iOS Simulator,name=iPhone 16' \
            -testPlan CITests
      - name: Cleanup
        if: always()
        run: |
          rm -f "$RUNNER_TEMP/cert.p12"
          security delete-keychain "$RUNNER_TEMP/app-signing.keychain-db"
```

## Server certificate

Use the following example to inspect a server you operate. Replace `api.example.com` with its hostname. Check the certificate against your deployment records before choosing a pin. A live connection alone cannot establish the correct pin. See [Apple’s identity pinning guide](https://developer.apple.com/news/?id=g9ejcf8y).

```bash
# From a live server:
openssl s_client -connect api.example.com:443 </dev/null 2>/dev/null | \
  openssl x509 -pubkey -noout | \
  openssl pkey -pubin -outform der | \
  openssl dgst -sha256 -binary | openssl enc -base64
```

## File protection

Apple calls Class B `NSFileProtectionCompleteUnlessOpen`. See [Data Protection classes](https://support.apple.com/guide/security/secb010e978a/web) for the platform constants and locking behavior.
