WIN_LOG_FILE = "botsv1.json"          
DNS_LOG_FILE = "botsv1_dns.json"      

SUSPICIOUS_WIN_EVENT_CODES = {
    "4625": "Failed logon",
    "4648": "Logon with explicit credentials",
    "4672": "Special privileges assigned",
    "4697": "Service installed",
    "4698": "Scheduled task created",
    "4702": "Scheduled task modified",
    "4703": "Privilege adjusted",
    "4719": "Audit policy changed",
    "4720": "User account created",
    "4722": "User account enabled",
    "4724": "Password reset attempt",
    "4728": "User added to global group",
    "4732": "User added to local group",
    "4738": "User account changed",
    "4756": "User added to universal group",
    "4768": "Kerberos TGT requested",
    "4771": "Kerberos pre-auth failed",
    "4776": "NTLM authentication",
    "1102": "Audit log cleared",
    "7045": "Service installed"
}

SUSPICIOUS_PROCESS_KEYWORDS = (
    "powershell", "cmd.exe", "wmic", "psexec", "mimikatz",
    "net.exe", "netsh", "reg.exe", "schtasks", "mshta",
    "rundll32", "regsvr32", "certutil", "bitsadmin",
    "vssadmin", "ntdsutil", "whoami", "nltest", "adfind",
)
