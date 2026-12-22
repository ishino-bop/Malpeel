rule Mops_Stealer_Markers
{
    meta:
        description = "Text left by the Mops Stealer bot or stub"
        reference = "Socket, Huntress, StepSecurity (Dec 2026)"
    strings:
        $mutex  = "RuntimeBrokerAds" ascii wide
        $mutex2 = "StealerLib" ascii wide
        $task1  = "SvcRestartTaskWindowsLogins" ascii wide
        $task2  = "MicrosoftUpdaterMachineCore" ascii wide
        $path   = "ProgramData\\Windows\\Microsoft\\RuntimeBroker" ascii wide nocase
        $reg    = "Software\\WinRAR\\Libs" ascii wide nocase
        $dga    = /(lav|ini){6}\.duckdns\.org/ ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of them or $dga)
}
