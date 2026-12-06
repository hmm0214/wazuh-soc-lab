#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Populates the soclab.internal domain with OUs, groups, users and deliberate
    weaknesses for attack simulation.  *** LAB USE ONLY — never run in production. ***

.DESCRIPTION
    - OU tree:  Corp\{Users\<Dept>, Workstations, Servers, Groups, ServiceAccounts, Admins}
    - ~50 users spread across 6 departments, each with a random strong password
    - One global security group per department
    - Five intentional misconfigurations (see $Weaknesses at the end) used in Phase 4
    - Writes every created credential to a CSV next to the script (git-ignored)

    Safe to re-run: existing OUs, groups and users are skipped.

.EXAMPLE
    Set-ExecutionPolicy -Scope Process Bypass
    .\ad-populate.ps1
    .\ad-populate.ps1 -UserCount 80 -Seed 42
#>
[CmdletBinding()]
param(
    [ValidateRange(10, 500)]
    [int]$UserCount = 50,

    # Same seed => same names on every rebuild of the lab
    [int]$Seed = 1337,

    [string]$CredsFile = (Join-Path $PSScriptRoot 'lab-credentials.csv')
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domain   = Get-ADDomain
$domainDN = $domain.DistinguishedName
$dnsRoot  = $domain.DNSRoot
$null     = Get-Random -SetSeed $Seed

$created = [System.Collections.Generic.List[object]]::new()

# ---------------------------------------------------------------- helpers ---
function New-LabOU {
    param([string]$Name, [string]$Path)
    $dn = "OU=$Name,$Path"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'")) {
        New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $false
        Write-Host "[+] OU     $dn" -ForegroundColor Green
    }
    return $dn
}

function New-LabGroup {
    param([string]$Name, [string]$Path, [string]$Description)
    if (-not (Get-ADGroup -Filter "SamAccountName -eq '$Name'")) {
        New-ADGroup -Name $Name -SamAccountName $Name -GroupScope Global `
            -GroupCategory Security -Path $Path -Description $Description
        Write-Host "[+] Group  $Name" -ForegroundColor Green
    }
}

function New-RandomPassword {
    param([int]$Length = 16)
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*-_=+')
    # One character from each set guarantees AD complexity, the rest from all sets
    $chars = foreach ($s in $sets) { $s[(Get-Random -Maximum $s.Length)] }
    $all = -join $sets
    $chars += 1..($Length - $sets.Count) | ForEach-Object { $all[(Get-Random -Maximum $all.Length)] }
    return -join ($chars | Sort-Object { Get-Random })
}

function New-LabUser {
    param(
        [string]$Sam, [string]$GivenName, [string]$Surname, [string]$Path,
        [string]$Department, [string]$Title, [string]$Password,
        [string]$Description = '', [string]$Note = ''
    )
    if (Get-ADUser -Filter "SamAccountName -eq '$Sam'") {
        Write-Host "[=] User   $Sam exists, skipped" -ForegroundColor DarkGray
        return $false
    }
    $params = @{
        Name                 = if ($GivenName) { "$GivenName $Surname" } else { $Sam }
        SamAccountName       = $Sam
        UserPrincipalName    = "$Sam@$dnsRoot"
        Path                 = $Path
        AccountPassword      = (ConvertTo-SecureString $Password -AsPlainText -Force)
        Enabled              = $true
        PasswordNeverExpires = $true
    }
    if ($GivenName)   { $params.GivenName   = $GivenName; $params.DisplayName = "$GivenName $Surname" }
    if ($Surname)     { $params.Surname     = $Surname }
    if ($Department)  { $params.Department  = $Department }
    if ($Title)       { $params.Title       = $Title }
    if ($Description) { $params.Description = $Description }
    New-ADUser @params

    $created.Add([pscustomobject]@{
        SamAccountName = $Sam
        Password       = $Password
        Department     = $Department
        Note           = $Note
    })
    Write-Host "[+] User   $Sam" -ForegroundColor Green
    return $true
}

# --------------------------------------------------------------- OU tree ---
$corp        = New-LabOU 'Corp' $domainDN
$usersOU     = New-LabOU 'Users' $corp
$groupsOU    = New-LabOU 'Groups' $corp
$svcOU       = New-LabOU 'ServiceAccounts' $corp
$adminsOU    = New-LabOU 'Admins' $corp
$null        = New-LabOU 'Workstations' $corp
$null        = New-LabOU 'Servers' $corp

$departments = [ordered]@{
    IT          = @('Systems Administrator', 'Helpdesk Technician', 'Network Engineer')
    HR          = @('HR Specialist', 'Recruiter', 'HR Manager')
    Finance     = @('Accountant', 'Financial Analyst', 'CFO')
    Sales       = @('Sales Executive', 'Account Manager', 'Sales Director')
    Marketing   = @('Content Writer', 'Marketing Specialist', 'Designer')
    Engineering = @('Software Engineer', 'QA Engineer', 'DevOps Engineer')
}

$deptOU = @{}
foreach ($dept in $departments.Keys) {
    $deptOU[$dept] = New-LabOU $dept $usersOU
    New-LabGroup "GG_$dept" $groupsOU "All $dept staff"
}

# ------------------------------------------------------------ regular users ---
$firstNames = @('An', 'Binh', 'Chi', 'Dung', 'Giang', 'Ha', 'Hieu', 'Hoa', 'Huy', 'Khanh',
                'Lan', 'Linh', 'Long', 'Mai', 'Minh', 'Nam', 'Ngoc', 'Phong', 'Quang', 'Son',
                'Tam', 'Thao', 'Trang', 'Tuan', 'Vy', 'Alice', 'Brian', 'Chloe', 'David', 'Emma')
$lastNames  = @('Nguyen', 'Tran', 'Le', 'Pham', 'Hoang', 'Phan', 'Vu', 'Dang', 'Bui', 'Do',
                'Ho', 'Ngo', 'Duong', 'Ly', 'Smith', 'Johnson', 'Brown', 'Taylor')

$deptNames = @($departments.Keys)
$regular   = [System.Collections.Generic.List[string]]::new()
$attempts  = 0
while ($regular.Count -lt $UserCount -and $attempts -lt $UserCount * 20) {
    $attempts++
    $first = $firstNames | Get-Random
    $last  = $lastNames  | Get-Random
    $sam   = "$first.$last".ToLower()
    if ($regular.Contains($sam)) { continue }

    $dept  = $deptNames | Get-Random
    $title = $departments[$dept] | Get-Random
    $null  = New-LabUser -Sam $sam -GivenName $first -Surname $last -Path $deptOU[$dept] `
                -Department $dept -Title $title -Password (New-RandomPassword)
    $regular.Add($sam)
    Add-ADGroupMember -Identity "GG_$dept" -Members $sam
}

# ---------------------------------------------------- deliberate weaknesses ---
# Each one is something real attackers abuse; Phase 4 attacks it, Phase 5 detects it.
$Weaknesses = @()

# 1) Kerberoastable service account with a weak password      (T1558.003)
if (New-LabUser -Sam 'svc_sql' -Path $svcOU -Department 'IT' -Title 'Service Account' `
        -Password 'Password123!' -Description 'SQL Server service account' -Note 'Kerberoasting') {
    Set-ADUser 'svc_sql' -ServicePrincipalNames @{ Add = "MSSQLSvc/db01.$($dnsRoot):1433" }
}
$Weaknesses += 'svc_sql         SPN + weak password        -> Kerberoasting   (T1558.003)'

# 2) Account without Kerberos pre-authentication               (T1558.004)
if (New-LabUser -Sam 'svc_backup' -Path $svcOU -Department 'IT' -Title 'Service Account' `
        -Password 'Winter2023!' -Description 'Legacy backup agent' -Note 'AS-REP roasting') {
    Set-ADAccountControl 'svc_backup' -DoesNotRequirePreAuth $true
}
$Weaknesses += 'svc_backup      no pre-auth required       -> AS-REP roasting (T1558.004)'

# 3) Over-privileged helpdesk account in Domain Admins          (T1078.002)
if (New-LabUser -Sam 'it.helpdesk' -GivenName 'IT' -Surname 'Helpdesk' -Path $adminsOU `
        -Department 'IT' -Title 'Helpdesk Technician' -Password 'Support@2024' `
        -Note 'Domain Admin, guessable password') {
    Add-ADGroupMember -Identity 'Domain Admins' -Members 'it.helpdesk'
}
$Weaknesses += 'it.helpdesk     Domain Admin, weak pwd     -> Valid accounts  (T1078.002)'

# 4) Password stored in the description attribute              (T1552)
$null = New-LabUser -Sam 'temp.contractor' -GivenName 'Temp' -Surname 'Contractor' `
            -Path $deptOU['Engineering'] -Department 'Engineering' -Title 'Contractor' `
            -Password 'Welcome1!' -Description 'Temp account - initial password: Welcome1!' `
            -Note 'Password in description'
$Weaknesses += 'temp.contractor password in description    -> Unsecured creds (T1552)'

# 5) Three regular users share a seasonal password              (T1110.003)
$sprayPassword = 'Summer2024!'
$sprayTargets  = $regular | Select-Object -First 3
foreach ($sam in $sprayTargets) {
    Set-ADAccountPassword -Identity $sam -Reset -NewPassword (ConvertTo-SecureString $sprayPassword -AsPlainText -Force)
    $row = $created | Where-Object SamAccountName -eq $sam
    if ($row) { $row.Password = $sprayPassword; $row.Note = 'Password spraying target' }
}
$Weaknesses += "$($sprayTargets -join ', ')  share '$sprayPassword' -> Password spraying (T1110.003)"

# ----------------------------------------------------------------- output ---
if ($created.Count -gt 0) {
    $append = Test-Path $CredsFile
    $created | Export-Csv -Path $CredsFile -NoTypeInformation -Encoding UTF8 -Append:$append
}

Write-Host ''
Write-Host "Created $($created.Count) new account(s). Credentials -> $CredsFile" -ForegroundColor Cyan
Write-Host 'Deliberate weaknesses (attack these in Phase 4):' -ForegroundColor Yellow
$Weaknesses | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
Write-Host ''
Write-Host "Total users in Corp OU: $((Get-ADUser -Filter * -SearchBase $corp).Count)"
