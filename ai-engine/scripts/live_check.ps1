# Live check of the analysis API on the laptop 2 host.
# Starts the API on 127.0.0.1:8000 with a throwaway key (never written to disk),
# sends two real alerts of the joint session to /analyze and /explain, prints
# the answers and the times, then stops the API.
#
# Run from ai-engine\:  powershell -ExecutionPolicy Bypass -File scripts\live_check.ps1 -Model gemma3:4b
param([string]$Model = "gemma3:4b")

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$key = [guid]::NewGuid().ToString("N")
$env:SOC_API_KEY = $key
$env:SOC_LLM_MODEL = $Model
$api = Start-Process -FilePath .venv\Scripts\python.exe -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -PassThru -WindowStyle Hidden
try {
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-RestMethod http://127.0.0.1:8000/health | Out-Null; break } catch { Start-Sleep -Milliseconds 500 }
    }
    $os = Get-CimInstance Win32_OperatingSystem
    "Model: $Model   free host RAM: {0:N1} GB" -f ($os.FreePhysicalMemory / 1MB)

    $headers = @{ "X-API-Key" = $key }
    # Windows PowerShell 5.1 reads a JSON answer without charset as Latin-1, which
    # garbles French accents; JSON is always UTF-8, so the bytes are decoded here.
    function Invoke-ApiPost([string]$Path, [byte[]]$Bytes) {
        $r = Invoke-WebRequest -UseBasicParsing -Method Post "http://127.0.0.1:8000$Path" -Headers $headers -ContentType "application/json; charset=utf-8" -Body $Bytes -TimeoutSec 120
        [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json
    }
    foreach ($fixture in "powershell_encoded_92057.json", "suricata_scan_86601.json") {
        $body = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText((Resolve-Path "tests\fixtures\$fixture")))
        $t = Measure-Command { $a = Invoke-ApiPost "/analyze" $body }
        ""
        "== $fixture"
        "/analyze  {0:N2} s  level={1}  base={2}  respond_before_llm={3}  group={4}" -f $t.TotalSeconds, $a.level, $a.score.base, $a.respond_before_llm, $a.group_key
        $explainBody = [Text.Encoding]::UTF8.GetBytes((@{ analysis_id = $a.analysis_id } | ConvertTo-Json))
        $t = Measure-Command { $e = Invoke-ApiPost "/explain" $explainBody }
        "/explain  {0:N2} s  label={1}  final={2}  level={3}  respond={4}  error={5}" -f $t.TotalSeconds, $e.label, $e.score.final, $e.level, $e.respond, $e.error
        "summary: $($e.summary)"
        "justification: $($e.justification)"
    }
    ""
    "ollama ps:"
    ollama ps
} finally {
    Stop-Process -Id $api.Id -Force
}
