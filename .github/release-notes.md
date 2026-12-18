## What's new in v0.3.0

- Read findings as cards in Overview and Findings. Choose Regular, Large or Extra large text and expand **Why this matters** for context.
- Choose **Manual steps** to see affected browser profiles. Search by profile name and expand a numbered guide for the browser and profile you want to check.
- Verify the profile folder before making changes. Windows settings and browser policies have separate instructions.
- Preview supported fixes before confirming. The preview uses your chosen text size.

Run a fresh scan after upgrading if an older finding cannot identify the affected profile.

**Windows 10 or 11, 64-bit. No installer, no admin rights.** Download
`lookingglass.exe`, put it anywhere, and run it. To remove it, delete the exe
and the folder `%LOCALAPPDATA%\LookingGlass`.

SHA-256 of `lookingglass.exe`:

```
__SHA256__
```

Check it before you run it:

```powershell
Get-FileHash .\lookingglass.exe
```

The file is not code-signed, so SmartScreen will say *Windows protected your
PC* the first time you run it. If the hash matches, choose **More info →
Run anyway**.

It was built by GitHub Actions from the commit this tag points at, not on
anyone's desktop, and carries a provenance attestation you can check:

```powershell
gh attestation verify .\lookingglass.exe -R __REPO__
```

Scanning only reads your browser profiles and a few registry values, and
nothing is sent anywhere. It changes something only when you press a button
that says what it will change first.
