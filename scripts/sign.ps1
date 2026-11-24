# Sign the built binary. Signs AFTER packing, before distribution.
# Replace with the signtool path from your signing setup.
param([string]$File = "target/x86_64-pc-windows-msvc/release/learninghub.exe")
$ErrorActionPreference = "Stop"
signtool sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com /a $File
signtool verify /pa $File
