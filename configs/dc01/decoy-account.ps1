# Decoy (honey) account on DC01: a service account nobody uses. Any Kerberos request for it,
# or any read of its directory object, is an attacker looking for targets.
#   - SPN set            -> Kerberoasting tools request a ticket for it (4769)
#   - no pre-auth needed -> AS-REP roasting tools request a TGT for it (4768, PreAuthType 0)
#   - SACL: Everyone, Read Property, Success -> LDAP enumeration / BloodHound reading the
#     object writes 4662 (needs "Audit Directory Service Access", enabled by SOC - Audit Policy)
# The password is long and random and is not stored anywhere: the account is never used, so
# the roasted hashes cannot be cracked and the decoy cannot become a real way in.
# Run on DC01: python scripts/labps.py dc01 -f configs/dc01/decoy-account.ps1
# Output: the decoy's objectGUID, used by rule 100508 (4662 names the object by GUID).
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$Name = 'svc_sqlreport'
$Spn  = 'MSSQLSvc/sqlrpt01.soclab.internal:1433'
$Ou   = 'OU=ServiceAccounts,OU=Corp,DC=soclab,DC=internal'
if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$Ou'" -ErrorAction SilentlyContinue)) {
    $Ou = 'CN=Users,DC=soclab,DC=internal'
}

$user = Get-ADUser -Filter "SamAccountName -eq '$Name'" -ErrorAction SilentlyContinue
if (-not $user) {
    $chars = [char[]]((48..57) + (65..90) + (97..122) + 33,35,37,42,43,45,61,63,64)
    $pw = -join (1..64 | ForEach-Object { $chars | Get-Random })
    New-ADUser -Name $Name -SamAccountName $Name -UserPrincipalName "$Name@soclab.internal" `
        -Path $Ou -Description 'SQL reporting service (legacy reports server)' `
        -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
        -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true
    Remove-Variable pw
    $user = Get-ADUser $Name
}
Set-ADUser $user -ServicePrincipalNames @{Replace = $Spn}
Set-ADAccountControl $user -DoesNotRequirePreAuth $true

# SACL: audit successful reads of any property by Everyone.
$path = "AD:\$($user.DistinguishedName)"
$acl = Get-Acl -Path $path -Audit
$everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
$have = $acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
    Where-Object { $_.IdentityReference -eq $everyone -and ($_.ActiveDirectoryRights -band 'ReadProperty') }
if (-not $have) {
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
        $everyone, [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
        [System.Security.AccessControl.AuditFlags]::Success)
    $acl.AddAuditRule($rule)
    Set-Acl -Path $path -AclObject $acl
}

$u = Get-ADUser $Name -Properties servicePrincipalName, userAccountControl, objectGUID
'decoy:      {0}' -f $u.DistinguishedName
'spn:        {0}' -f ($u.servicePrincipalName -join ', ')
'no preauth: {0}' -f [bool]($u.userAccountControl -band 0x400000)
'objectGUID: {0}' -f $u.objectGUID
'sacl:       {0}' -f ((Get-Acl -Path $path -Audit).Audit | Where-Object { $_.IdentityReference -match 'Everyone' } |
    ForEach-Object { "$($_.IdentityReference) $($_.ActiveDirectoryRights) $($_.AuditFlags)" })
