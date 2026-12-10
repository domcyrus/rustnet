# RustNet: live Overview, browser inspection in Details, Activity, Graph (60s/30s),
# and Health & Host diagnostics.
# Published assets use the Linux ARM64 release with eBPF and live browser/CLI traffic.
# The commands below target native Linux.
# Render with scripts/record-rustnet-demo.sh on Linux after setting capture
# capabilities. Use live traffic and verify rustnet --version first.
# Keep the warm-up hidden so the 60s traffic graphs are populated before showing.

Output assets/rustnet.gif

Set Theme "Catppuccin Mocha"
Set FontFamily "JetBrainsMono Nerd Font Mono"
Set FontSize 14
Set Width 1600
Set Height 1060
Set Padding 12
Set TypingSpeed 45ms
Set Framerate 20
Set PlaybackSpeed 1.0

Hide
Type "target/release/rustnet -i any --theme catppuccin-mocha"
Enter
Sleep 55s
Show

# Act 1: Full-width Overview with live browser + dev connections, Trend
# sparklines, and the Health & Host alert in the header/sidebar.
Sleep 4.5s

# Act 2: Group by process, step down to Chromium, expand its connection list,
# and open an h2/TLS 1.3 connection in the full multi-pane Details dashboard.
Type "a"
Sleep 2.2s
Down
Sleep 1.0s
Space
Sleep 2.5s
Down
Sleep 1.0s
Enter
Sleep 4.5s
Type "j"
Sleep 3.5s

# Act 3: Compare all apps in Activity, then inspect macro RX/TX waves in
# Graph (60s + 30s live zoom).
Type "3"
Sleep 4.0s
Type "4"
Sleep 4.5s
Type "w"
Sleep 3.5s

# Act 4: Follow up on the Health & Host alert across Findings, Sockets,
# Interfaces, and Passive DNS.
Type "5"
Sleep 1.5s
Type "e"
Sleep 3.8s
Type "v"
Sleep 2.8s
Type "v"
Sleep 2.0s
Type "v"
Sleep 3.5s

Hide
Type "q"
Sleep 200ms
Type "q"
