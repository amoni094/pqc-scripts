# Notes (remaining low-severity)

High and medium issues from two adversarial passes were fixed in the scripts. Left as accepted limits:

- `irm | iex` and `curl | bash` trust GitHub raw and the transport. Prefer cloning the repo and running the files you read. Piped runs fetch `lib/common.sh` / `lib/Common.ps1` as a second request from the same repo.
- Piped `--dry-run` needs `bash -s -- --dry-run` (or `PQC_DRY_RUN=1` on Windows). Bare `curl | bash` cannot see flags after the pipe.
- Custom Mozilla profile names that are not `*.default`, `*.default-release`, `*.default-esr`, and are not `Default=1` in `profiles.ini`, are not touched.
- Chromium, Chrome Beta/Canary/Dev, Edge Dev, and Firefox Nightly/Developer Edition paths are not first-class. Linux Chrome policy is Google Chrome’s `/etc/opt/chrome`, not Chromium’s `/etc/chromium`.
- Flatpak Chrome/Edge may ignore `/etc/opt/*/policies`; the summary mentions this when a Flatpak Chrome is listed. Firefox/Thunderbird Flatpak profiles **are** written.
- macOS `/Library/Managed Preferences` can require a logout before Chrome/Edge pick it up. Empty `.app` bundles are treated as not installed.
- Snap/Flatpak `command -v firefox` wrappers count as native **and** the confined profile tree is also hardened when snap/flatpak is listed — both on purpose.
- Windows Schannel TLS 1.2 stays enabled unless the operator types `DISABLE` or sets `PQC_DISABLE_TLS12=1`. That is deliberate: it is machine-wide.
- Outlook (new Appx) and classic `OUTLOOK.EXE` both go through Schannel on Windows; neither gets a unique PQC pref.
- Bootstrap loaders are duplicated at the top of each wrapper so a single piped file can still find `lib/`.
- No backup copy of `user.js` is kept; merge is idempotent and strips only the three PQC prefs.
