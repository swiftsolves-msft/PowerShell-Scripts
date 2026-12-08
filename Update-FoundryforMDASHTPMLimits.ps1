<#
  Set 1,000,000 TPM on the MDASH model deployments in a Microsoft Foundry resource
  Models: gpt-5.4, gpt-5.3-codex, gpt-5.4-mini
  Run in: Azure Cloud Shell (PowerShell)
#>

# ---- Fill these in ----
$SubscriptionId = "<subscription-id>"
$ResourceGroup  = "<resource-group-name>"
$FoundryName    = "<foundry-resource-name>"
# -----------------------

$Models     = @("gpt-5.4", "gpt-5.3-codex", "gpt-5.4-mini")
$TargetTpm  = 1000000
$Capacity   = $TargetTpm / 1000          # 1 capacity unit = 1,000 TPM
$ApiVersion = "2024-10-01"

Set-AzContext -Subscription $SubscriptionId | Out-Null
$base = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.CognitiveServices/accounts/$FoundryName/deployments"

# Get all deployments in the Foundry resource
$list = Invoke-AzRestMethod -Method GET -Path "${base}?api-version=$ApiVersion"
if ($list.StatusCode -ne 200) { throw "Could not read deployments: $($list.Content)" }
$deployments = ($list.Content | ConvertFrom-Json).value

foreach ($model in $Models) {
    $found = @($deployments | Where-Object { $_.properties.model.name -eq $model })
    if ($found.Count -eq 0) {
        Write-Warning "No deployment found for $model - deploy it first, then re-run."
        continue
    }

    foreach ($d in $found) {
        Write-Host "Setting $($d.name) ($model, $($d.sku.name)) to $TargetTpm TPM..." -ForegroundColor Cyan

        # Keep the existing model, version, deployment type and content filter; change only capacity
        $body = @{
            sku        = @{ name = $d.sku.name; capacity = $Capacity }
            properties = @{
                model = @{
                    format  = $d.properties.model.format
                    name    = $d.properties.model.name
                    version = $d.properties.model.version
                }
            }
        }
        if ($d.properties.raiPolicyName)        { $body.properties.raiPolicyName        = $d.properties.raiPolicyName }
        if ($d.properties.versionUpgradeOption) { $body.properties.versionUpgradeOption = $d.properties.versionUpgradeOption }

        $r = Invoke-AzRestMethod -Method PUT `
                -Path "${base}/$($d.name)?api-version=$ApiVersion" `
                -Payload ($body | ConvertTo-Json -Depth 10)

        if ($r.StatusCode -in 200, 201, 202) {
            Write-Host "  Updated." -ForegroundColor Green
        } else {
            Write-Warning "  Failed ($($r.StatusCode)): $($r.Content)"
        }
    }
}

# Show the result
Start-Sleep -Seconds 10
$after = ((Invoke-AzRestMethod -Method GET -Path "${base}?api-version=$ApiVersion").Content | ConvertFrom-Json).value
$after | Where-Object { $Models -contains $_.properties.model.name } |
    Select-Object @{n="Deployment";e={$_.name}},
                  @{n="Model";e={$_.properties.model.name}},
                  @{n="Type";e={$_.sku.name}},
                  @{n="TPM";e={$_.sku.capacity * 1000}},
                  @{n="State";e={$_.properties.provisioningState}} |
    Format-Table -AutoSize