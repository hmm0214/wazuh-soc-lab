@echo off
rem VMware Tools resume script for Windows (tools.conf [powerops] resume-script).
rem After a suspend the Velociraptor client keeps its old TCP connection to SOAR01:8000; FW01 has
rem expired that state and drops the packets (100311), so the client stalls until restarted.
rem Runs the stock resume script first (DHCP renew), then restarts the client.
call "C:\Program Files\VMware\VMware Tools\resume-vm-default.bat"
net stop Velociraptor >nul 2>&1
net start Velociraptor >nul 2>&1
eventcreate /L APPLICATION /SO SoclabResume /T INFORMATION /ID 900 /D "Velociraptor client restarted after resume" >nul 2>&1
exit /b 0
