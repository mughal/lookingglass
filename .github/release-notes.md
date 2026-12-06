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
