param(
    [int]$StartupDelaySeconds = 2,
    [int]$RequestTimeoutSeconds = 30
)

$root = Split-Path -Parent $PSScriptRoot
$serverProject = Join-Path $root 'RaceServer\RaceServer.csproj'
$clientProject = Join-Path $root 'RaceClient\RaceClient.csproj'
$serverExe = Join-Path $root 'RaceServer\bin\Debug\net8.0\RaceServer.exe'
$clientExe = Join-Path $root 'RaceClient\bin\Debug\net8.0\RaceClient.exe'
$serverOut = Join-Path $root 'server.out.log'
$serverErr = Join-Path $root 'server.err.log'
$clientOut = Join-Path $root 'client.out.log'
$clientErr = Join-Path $root 'client.err.log'

Set-Location $root

Stop-Process -Name RaceServer,RaceClient -Force -ErrorAction SilentlyContinue
Remove-Item $serverOut,$serverErr,$clientOut,$clientErr -ErrorAction SilentlyContinue

dotnet build $serverProject -p:UseSharedCompilation=false
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet build $clientProject -p:UseSharedCompilation=false
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$serverCmd = '$env:SMBLIBRARY_RACE_TRACE=''1''; & ''' + $serverExe + ''''
$clientCmd = '$env:SMBLIBRARY_RACE_TRACE=''1''; & ''' + $clientExe + ''''

$server = $null
$client = $null

try
{
    $server = Start-Process powershell -ArgumentList '-NoProfile','-Command',$serverCmd -WorkingDirectory $root -RedirectStandardOutput $serverOut -RedirectStandardError $serverErr -PassThru
    Start-Sleep -Seconds $StartupDelaySeconds

    $client = Start-Process powershell -ArgumentList '-NoProfile','-Command',$clientCmd -WorkingDirectory $root -RedirectStandardOutput $clientOut -RedirectStandardError $clientErr -PassThru
    Start-Sleep -Seconds $StartupDelaySeconds

    try
    {
        Invoke-WebRequest -Uri 'http://127.0.0.1:5099/start' -Method Post -TimeoutSec $RequestTimeoutSeconds | Out-Null
    }
    catch
    {
        Write-Host "REQUEST ERROR: $($_.Exception.Message)"
    }

    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline)
    {
        $client.Refresh()
        if ($client.HasExited)
        {
            break
        }

        Start-Sleep -Milliseconds 250
    }

    [PSCustomObject]@{
        ClientExited = $client.HasExited
        ServerExited = $server.HasExited
        ClientOut = $clientOut
        ClientErr = $clientErr
        ServerOut = $serverOut
        ServerErr = $serverErr
    } | Format-List
}
finally
{
    if ($client -and -not $client.HasExited)
    {
        Stop-Process -Id $client.Id -Force
    }

    if ($server -and -not $server.HasExited)
    {
        Stop-Process -Id $server.Id -Force
    }
}
