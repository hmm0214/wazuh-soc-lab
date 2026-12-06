# Firewall matrix check, run on a CORP host (DC01/WS01). Expected results per docs/ip-plan.md.
$tests = @(
    @{ Name = 'CORP -> Internet 443';        Host = '1.1.1.1';      Port = 443;  Expect = $true  }
    @{ Name = 'CORP -> ATTACK gateway 443';  Host = '10.10.40.254'; Port = 443;  Expect = $false }
    @{ Name = 'CORP -> SOC gateway 443';     Host = '10.10.30.254'; Port = 443;  Expect = $false }
    @{ Name = 'CORP -> DMZ gateway 22';      Host = '10.10.20.254'; Port = 22;   Expect = $false }
)
foreach ($t in $tests) {
    $ok = (Test-NetConnection $t.Host -Port $t.Port -WarningAction SilentlyContinue -InformationLevel Quiet)
    $verdict = if ($ok -eq $t.Expect) { 'PASS' } else { 'FAIL' }
    '{0}  {1,-28} reachable={2,-5} expected={3}' -f $verdict, $t.Name, $ok, $t.Expect
}
