# RustNet v1.8.0: live Overview, grouping, Details, Activity, Graph and Health & Host.
# Published assets use the v1.8.0 Linux ARM64 release with eBPF and generated
# traffic on an isolated Docker network. The commands below target native Linux.
# Render with scripts/record-rustnet-demo.sh on Linux after setting capture
# capabilities. Use generated traffic and verify rustnet --version first.
# Keep the warm-up hidden and allow time to read each view.

Output assets/rustnet.gif

Set Theme "Catppuccin Mocha"
Set FontFamily "JetBrainsMono Nerd Font Mono"
Set FontSize 16
Set Width 1600
Set Height 1000
Set Padding 12
Set TypingSpeed 30ms
Set Framerate 15
Set PlaybackSpeed 1.0

Hide
Type "target/release/rustnet -i any --theme catppuccin-mocha"
Enter
Sleep 12s
Show

# Follow the Overview health warning into the underlying evidence.
Sleep 4s
Type "5"
Sleep 2s
Type "tegj"
Sleep 6s

# Show process groups and their throughput trends at full width.
Type "1"
Type "i"
Type "a"
Sleep 3s
Type "/process:curl"
Enter
Sleep 1s
Space
Sleep 2s
Down
Enter
Sleep 4s

# Restore the full traffic view, then compare Activity and Graph.
Type "1"
Escape
Type "a"
Type "i"
Type "3"
Sleep 4s
Type "4"
Sleep 4s

# Visit socket inventory and passive DNS analytics.
Type "5"
Type "v"
Sleep 3s
Type "vv"
Sleep 3s

# Return to the opening view for a gentle loop.
Type "1"
Sleep 3s
Hide
Type "q"
Sleep 200ms
Type "q"
