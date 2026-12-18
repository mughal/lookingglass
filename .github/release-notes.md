## What's new in v0.4.0

- Click any of the nine dashboard totals to inspect the records behind it. For example, **Cross-site cookies** opens Cookies with the matching filter selected.
- Select a finding count, sensitive data row or completed change to review its details.
- Use the shortcut beside an affected profile to open its browser settings. Looking Glass checks the profile before launching. Windows settings and browser policies have separate shortcuts.
- Chrome, Edge and other Chromium browsers may block direct navigation. **Open + copy address** replaces the clipboard with the settings address. If the page does not open, check the profile, then press Ctrl+L, Ctrl+V and Enter. Use **Copy address** for Tor Browser or a custom installation.

Close the browser before applying a fix that needs its files.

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
