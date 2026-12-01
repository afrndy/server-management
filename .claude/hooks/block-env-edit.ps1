# PreToolUse: block edits to real .env files. .env.example stays editable.
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$path = $payload.tool_input.file_path

if ($path) {
    $name = [System.IO.Path]::GetFileName($path)
    if ($name -like '.env*' -and $name -ne '.env.example') {
        [Console]::Error.WriteLine("Blocked: $name holds secrets (SSH credentials, app key). Ask the user to edit it by hand.")
        exit 2
    }
}

exit 0
