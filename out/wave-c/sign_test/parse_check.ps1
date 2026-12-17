param([string[]]$Paths)
$total = 0
foreach ($p in $Paths) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tokens, [ref]$errors)
    "{0}  ParseFile({1}): errors={2}, tokens={3}" -f $PSVersionTable.PSVersion.ToString(), $p, $errors.Count, $tokens.Count
    foreach ($e in $errors) { "   ERROR: {0} (line {1})" -f $e.Message, $e.Extent.StartLineNumber }
    $total += $errors.Count
}
"TOTAL PARSE ERRORS: $total"
