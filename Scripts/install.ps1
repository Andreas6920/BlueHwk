<#
# Download Repo

    # Repo info
        $repoOwner = "Andreas6920"
        $repoName = "WinOptimizer"
        $branch = "main"

    #  Powershell Module Path
        $extractPath = $env:PSmodulepath.split(";")[1]
    
    # Download Zip
        $zipUrl = "https://github.com/$repoOwner/$repoName/archive/refs/heads/$branch.zip"
        $zipPath = "$env:TEMP\$repoName.zip"
        (New-Object net.webclient).Downloadfile($zipUrl, $zipPath)

    # Extract Zip
        Expand-Archive -Path $zipPath -DestinationPath $extractPath -Force
        $innerFolder = Join-Path $extractPath "$repoName-$branch"
        if (Test-Path $innerFolder) {
            Move-Item -Path $innerFolder\* -Destination $extractPath -Force
            Remove-Item $innerFolder -Recurse -Force}

# Install Repo
    # Import-Module $repoName -Force

# API-keys
    # Something here


#>