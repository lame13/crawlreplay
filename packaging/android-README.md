# Android arm64 CLI

This archive contains the crawler-visible release checker for Android arm64.
It is a command-line binary, not an APK.

Recommended use:

1. Install Termux from its official distribution channel.
2. Copy `crawlreplay` to a user-controlled directory.
3. Run `chmod 755 crawlreplay`.
4. Run `./crawlreplay --help`.

Advanced users can also use `adb push` and `adb shell` on a device they
control.

The binary makes the same outbound HTTP requests as the desktop build. Use a
candidate origin and logs that you are authorized to inspect.
