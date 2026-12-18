## What's new in v0.2.0

- Start with a guided privacy scan and see open findings, high priorities and scan warnings on the dashboard.
- Search findings and Windows registry settings. Choose **Guided fixes** to see changes you can preview.
- Desktop scans now save full history URLs and page titles only if you opt in. The scan still counts links with tracking parameters. CLI defaults are unchanged.
- **Forget pages** now asks first and deletes saved pages only from the selected scan. This leaves browser history and other scans intact.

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
