rule Zeus_Injected_Module_Mem
{
    meta:
        description = "Zeus-family injected module (zeus.vmem)"
        author = "Omar"
    strings:
        $err1 = "Unknown command at line %u." ascii
        $err2 = "Syntax error at line %u." ascii
        $err3 = "Script already executed." ascii
        $err4 = "Internal command error at line %u." ascii
        $ftp1 = ";server=" ascii
        $ftp2 = ";password=" ascii
        $rfb  = "RFB 003.003" ascii
        $ck   = "IE Cookies:" ascii
        $ps   = "PStoreCreateInstance" ascii
        $cab  = "FCIAddFile" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of ($err*) and 2 of ($ftp1, $ftp2, $rfb, $ck, $ps, $cab)
}
