# Public upload cases cited by upload-surface

What this is for: the public guidelines, reports, research and advisories behind the `[n]` citations in `upload-surface`. They show prerequisites and possible downstream consumers; they're not target-specific findings or a payload catalogue. Follow the program and live-testing policies before trying an idea from one.

[1] https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html (OWASP File Upload Cheat Sheet)
[2] https://portswigger.net/web-security/file-upload (PortSwigger: upload acceptance versus execution or retrieval)
[3] https://hackerone.com/reports/311998 (Uppy SVG report; the site's internal systems were the failing boundary)
[4] https://www.sonarsource.com/blog/wordpress-image-remote-code-execution (WordPress: image-edit metadata, destination path, fallback retrieval)
[5] https://www.sonarsource.com/blog/osclass-remote-code-execution-via-image-file (osClass: EXIF-held PHP plus file inclusion and an admin session)
[6] https://snyk.io/blog/zip-slip-vulnerability (Zip Slip: archive traversal entries overwrite on extraction)
[7] https://github.com/advisories/GHSA-pjch-4g28-fxx7 (TwelveMonkeys XMP parser XXE)
[8] https://github.com/advisories/GHSA-q95h-cqrv-8jv5 (ExifTool: hostile metadata to code execution)
[27] https://hackerone.com/reports/139245 (cited for filename XSS)
