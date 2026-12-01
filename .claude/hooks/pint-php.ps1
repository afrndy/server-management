# PostToolUse: format edited PHP files with Laravel Pint.
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$path = $payload.tool_input.file_path

if ($path -and $path -like '*.php' -and (Test-Path $path)) {
    & php vendor/bin/pint $path --format agent | Out-Null
}

exit 0
