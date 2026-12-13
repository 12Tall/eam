@echo off
set "EAM_TEST_TASK=EAMTestRunner"
rem EAM test VM: runs once at the end of Windows setup (dockur /oem).
rem Installs a logon task that runs the EAM job runner elevated for the autologon user.
mkdir C:\EAMTest 2>nul
rem A test VM must never sleep/hibernate on idle (QEMU has no S3, Windows would power off).
powercfg /change standby-timeout-ac 0
powercfg /change hibernate-timeout-ac 0
powercfg /change monitor-timeout-ac 0
powercfg /hibernate off
rem Start the 90-day evaluation (an unactivated/expired evaluation powers off every hour).
cscript //Nologo %windir%\system32\slmgr.vbs /ato
copy /Y C:\OEM\runner.ps1 C:\EAMTest\runner.ps1
schtasks /Create /F /TN "%EAM_TEST_TASK%" /SC ONLOGON /RL HIGHEST /TR "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\EAMTest\runner.ps1"
schtasks /Run /TN "%EAM_TEST_TASK%"
