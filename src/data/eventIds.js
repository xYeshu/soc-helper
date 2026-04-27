export const eventIds = [
  // --- EXISTING LOGON & AUTH ---
  {
    eventId: "4624",
    name: "An account was successfully logged on",
    category: "Logon",
    description: "Generated when an account successfully logs onto the system. This event contains crucial information such as the Logon Type, which defines how the user accessed the system (e.g., Interactive, Network, RDP).",
    socRelevance: "Crucial for identifying Lateral Movement, RDP hijacks (Logon Type 10), stolen credential usage (Logon Type 3 over anomalous ports), and Pass-the-Hash attacks (Logon Type 9). Analysts should continuously baseline 'normal' Logon Types per user/host.",
    suspiciousWhen: "Logon Type 9 (NewCredentials) indicates potential Pass-the-Hash. Logon Type 10 (RDP) from external IPs or unexpected subnets. Logon Type 3 (Network) from workstations to Domain Controllers not associated with expected admin activity.",
    mitre: "T1078 - Valid Accounts",
    keyFields: ["Logon Type", "TargetUserName", "IpAddress"]
  },
  {
    eventId: "4625",
    name: "An account failed to log on",
    category: "Logon",
    description: "Generated when a login attempt fails for a local or domain account. Includes the Failure Reason and Sub Status code.",
    socRelevance: "High volumes indicate Brute Force or Password Spraying. Single unexpected failures for high-privilege accounts can be precursors to targeted compromise. Frequent failure against disabled accounts suggests outdated scripts or persistent adversary tools.",
    suspiciousWhen: "Rapid bursts of 4625s against one account (Brute Force) or many accounts (Password Spraying). Single failures involving 'krbtgt' or DefaultAdministrator. Failures where SubStatus is 0xC0000072 (Account Disabled).",
    mitre: "T1110 - Brute Force",
    keyFields: ["TargetUserName", "IpAddress", "Status", "SubStatus", "LogonType"]
  },
  {
    eventId: "4648",
    name: "A logon was attempted using explicit credentials",
    category: "Logon",
    description: "Generated when a process attempts to log on an account by explicitly specifying that account's credentials. Commonly seen with RunAs or mapped network drives.",
    socRelevance: "Often used by attackers to switch context to a higher privileged account (RunAs) or during Pass-the-Hash / Overpass-the-Hash scenarios.",
    suspiciousWhen: "When TargetUserName belongs to a highly privileged account (like a Domain Admin) being executed from a non-admin workstation, or combined with processes like cmd.exe or powershell.exe taking explicit credentials.",
    mitre: "T1134 - Access Token Manipulation",
    keyFields: ["SubjectUserName", "TargetUserName", "ProcessName", "IpAddress"]
  },
  
  // --- NEW LOGON/LOGOFF ---
  {
    eventId: "4634",
    name: "Logoff process completed for user",
    category: "Logon",
    description: "Generated when a logon session is entirely destroyed.",
    socRelevance: "Helps construct exact timelines of threat actor activity by determining precisely when an interactive or network session ended.",
    suspiciousWhen: "Usually benign natively, but suspicious if it immediately follows a brief Logon Type 3 or Logon Type 10 connection to a critical server at unexpected times.",
    mitre: "T1078 - Valid Accounts",
    keyFields: ["TargetUserName", "LogonType"]
  },
  {
    eventId: "4647",
    name: "User Initiated logoff",
    category: "Logon",
    description: "Occurs when a user explicitly initiates a logoff (e.g. clicking 'Log off' from the Start menu).",
    socRelevance: "Provides confirmation of human/interactive logoff compared to automated termination. Helps differentiate between human adversaries and scripts.",
    suspiciousWhen: "A high-privilege account initiating logoff from a server at irregular hours or after anomalous data access.",
    mitre: "T1078 - Valid Accounts",
    keyFields: ["TargetUserName"]
  },
  {
    eventId: "4779",
    name: "User disconnected terminal server or virtual host session without logging off",
    category: "Logon",
    description: "Generated when a user disconnects an RDP session by closing the window instead of formally logging out.",
    socRelevance: "Key for RDP tracking. Attackers often disconnect rather than log off to leave their graphical sessions and tools running in the background.",
    suspiciousWhen: "A session bound to a critical user account is abandoned on a pivotal server (like a jump box or Domain Controller) without properly exiting.",
    mitre: "T1021.001 - Remote Desktop Protocol",
    keyFields: ["AccountName", "ClientAddress", "SessionName"]
  },

  // --- NEW AUTHENTICATION FAILURES (PROTECTED USERS/KERBEROS) ---
  {
    eventId: "4820",
    name: "A Kerberos TGT was denied",
    category: "Kerberos",
    description: "A Ticket-granting-ticket was specifically denied.",
    socRelevance: "Tracks advanced perimeter defenses enforcing Kerberos access policies. Helps identity unapproved devices attempting network authentication.",
    suspiciousWhen: "Multiple denials stemming from a single host indicating a script or attacker failing to bypass network-level access controls.",
    mitre: "T1558 - Steal or Forge Kerberos Tickets",
    keyFields: ["TargetUserName", "IpAddress"]
  },
  {
    eventId: "4821",
    name: "A Kerberos service ticket was denied",
    category: "Kerberos",
    description: "Denied because the user, device, or both does not meet the access control restrictions (e.g., authentication silos).",
    socRelevance: "Important for Zero Trust architectures. Shows that a user attempted to access an SPN/service they explicitly lack policy access to.",
    suspiciousWhen: "A 'Tier 0' admin attempts to request TGS tickets for 'Tier 2' workstations, or vice versa, violating the administrative tier model.",
    mitre: "T1558 - Steal or Forge Kerberos Tickets",
    keyFields: ["TargetUserName", "ServiceName"]
  },
  {
    eventId: "4822",
    name: "NTLM authentication failed (Protected User group)",
    category: "Logon",
    description: "NTLM auth failed specifically because the targeted account is inside the 'Protected Users' AD group, which fundamentally rejects NTLM.",
    socRelevance: "Excellent indicator of compromise. Attackers relying on purely automated NTLM-based Pass-the-Hash tools (like older versions of Mimikatz or Impacket) will trigger this against Protected Users admins.",
    suspiciousWhen: "Always highly suspicious. Tools using NTLM fallback failing against your most secure administrative accounts.",
    mitre: "T1556 - Modify Authentication Process",
    keyFields: ["TargetUserName", "WorkstationName"]
  },
  {
    eventId: "4823",
    name: "NTLM authentication failed (access control restrictions)",
    category: "Logon",
    description: "NTLM authentication failed because of explicit Authentication Policies requiring Kerberos or specific silos.",
    socRelevance: "Monitors attempts to bypass modern Kerberos restrictions using legacy NTLM protocols.",
    suspiciousWhen: "Consistent attempts to force NTLM authentication across the environment, hinting at legacy lateral movement tools.",
    mitre: "T1110 - Brute Force",
    keyFields: ["TargetUserName", "WorkstationName"]
  },
  {
    eventId: "4824",
    name: "Kerberos pre-auth DES/RC4 failed",
    category: "Kerberos",
    description: "Failed because the account was a member of the Protected User group, which blocks weak encryption like DES and RC4.",
    socRelevance: "Detects legacy Kerberoasting or AS-REP Roasting attempts that specifically request weak RC4 encryption cyphers out of desperation or hardcoded attacker tools.",
    suspiciousWhen: "Almost always suspicious. Threat actors frequently request RC4 encrypted tickets because RC4 hashes are significantly easier to crack offline with Hashcat than AES256.",
    mitre: "T1558 - Steal or Forge Kerberos Tickets",
    keyFields: ["TargetUserName", "IpAddress"]
  },

  // --- POWERSHELL LOGGING ---
  {
    eventId: "4103",
    name: "PowerShell Module Logging",
    category: "Script Execution",
    description: "Records pipeline execution details for PowerShell modules.",
    socRelevance: "Captures the exact cmdlets, parameters, and variable values passed into PowerShell execution. Critical for deobfuscating malicious scripts.",
    suspiciousWhen: "Use of modules like 'Net.WebClient', 'Invoke-Expression' (IEX), 'System.Reflection.Assembly', or heavy Base64 encoding.",
    mitre: "T1059.001 - PowerShell",
    keyFields: ["ContextInfo", "Payload"]
  },
  {
    eventId: "4104",
    name: "PowerShell Script Block Logging",
    category: "Script Execution",
    description: "Captures the full raw content of PowerShell script blocks as they are executed, before execution.",
    socRelevance: "The ultimate weapon against obfuscated PowerShell. Even if the attacker obfuscates the initial script, the engine will trigger Event 4104 showing the fully deobfuscated payload.",
    suspiciousWhen: "Script blocks containing known malware signatures, AMSI bypass techniques, shellcode injection references ('VirtualAlloc'), or embedded binaries (MZ headers).",
    mitre: "T1059.001 - PowerShell",
    keyFields: ["ScriptBlockText", "Path"]
  },

  // --- EXISTING PROCESS CREATION & PERSISTENCE ---
  {
    eventId: "4688",
    name: "A new process has been created",
    category: "Process Creation",
    description: "Logs whenever a new child process is executed. Requires 'Audit Process Creation' to be enabled. If configured correctly, it captures the full command line execution.",
    socRelevance: "The most definitive telemetry for tracking Malware Execution, Living off the Land (LoL) binaries (e.g., PowerShell, WMI, Certutil), and interactive adversary behavior. Always monitor parent-child process anomalies.",
    suspiciousWhen: "Processes executing from temporary directories (C:\\Users\\...\\AppData\\Local\\Temp). PowerShell running with 'ExecutionPolicy Bypass' or 'EncodedCommand'. Standard system processes mimicking from weird paths (e.g., C:\\Temp\\svchost.exe).",
    mitre: "T1059 - Command and Scripting Interpreter",
    keyFields: ["NewProcessName", "ParentProcessName", "CommandLine", "SubjectUserName"]
  },
  
  // --- PRIVILEGE USE & OBJECT ACCESS ---
  {
    eventId: "4656",
    name: "Request to handle or access an object",
    category: "Object Access",
    description: "Logged when an object (file, registry, SAM) is requested for a specific handle operation.",
    socRelevance: "Monitors attempts to interact with critical OS resources.",
    suspiciousWhen: "A non-system user initiates a handle request against the SAM database, LSASS, or NTDS.DIT files.",
    mitre: "T1005 - Data from Local System",
    keyFields: ["ObjectName", "AccessMask", "ProcessName"]
  },
  {
    eventId: "4658",
    name: "Handle to an object was closed",
    category: "Object Access",
    description: "Marks the end of an interaction with an object (pairing with 4656/4663).",
    socRelevance: "Useful to determine exactly how long a file or object remained open by an untrusted process.",
    suspiciousWhen: "Usually benign on its own, but contextually suspicious when tied to a malicious 4656 event ID.",
    mitre: "T1005 - Data from Local System",
    keyFields: ["HandleId", "ProcessId"]
  },
  {
    eventId: "4659",
    name: "Handle to an object was requested with intent to delete",
    category: "Object Access",
    description: "Generated when a process specifically asks for delete access to an audited file or registry key.",
    socRelevance: "Strong indicator of anti-forensics, defensive evasion, or ransomware staging (wiping backups or event logs).",
    suspiciousWhen: "A script or unrecognized binary requests INTENT TO DELETE on backup volume shadow copies (vssadmin equivalents) or vital application logs.",
    mitre: "T1070 - Indicator Removal on Host",
    keyFields: ["ObjectName", "ProcessName"]
  },
  {
    eventId: "4660",
    name: "Object deleted",
    category: "Object Access",
    description: "Logs the successful deletion of an object (like a file or registry key).",
    socRelevance: "Definitively confirms that the attacker successfully wiped a tool, log, or evidence file.",
    suspiciousWhen: "Occurs concurrently with the wiping of Prefetch files, Event Logs (*.evtx files), or C:\\Temp directories immediately post-execution.",
    mitre: "T1070 - Indicator Removal on Host",
    keyFields: ["ObjectName", "ProcessName"]
  },
  {
    eventId: "4664",
    name: "Attempt to create a hard link was made",
    category: "Object Access",
    description: "A user attempted to create a hard link pointing to an existing file.",
    socRelevance: "Used in elevation of privilege attacks (like arbitrary file overwrite zero-days in Windows services).",
    suspiciousWhen: "A low-privileged user process creates hard links towards system-critical / unmodifiable executables.",
    mitre: "T1574 - Hijack Execution Flow",
    keyFields: ["ObjectName", "LinkName", "ProcessName"]
  },
  {
    eventId: "4670",
    name: "Object permissions were changed",
    category: "Object Access",
    description: "Permissions on a file, registry key, or Active Directory object were modified (SACL/DACL update).",
    socRelevance: "Attackers do this to grant themselves sustained backdoor access to AD objects or system folders.",
    suspiciousWhen: "SDDL (Security Descriptor) strings are modified on AdminSDHolder or critical GPO paths to give 'Everyone' full control.",
    mitre: "T1222 - File and Directory Permissions Modification",
    keyFields: ["ObjectName", "ProcessName", "OriginalSecurityDescriptor", "NewSecurityDescriptor"]
  },
  {
    eventId: "4672",
    name: "Special Privileges Assigned to New Logon",
    category: "Privilege Use",
    description: "Occurs immediately after a successful logon if that account holds administrative rights (e.g. SeDebugPrivilege).",
    socRelevance: "Signals that a 'Super User' was just created or logged in. Crucial for catching the exact moment an attacker elevates privileges to SYSTEM or Domain Admin.",
    suspiciousWhen: "An unfamiliar logon (4624) is instantly followed by 4672 assigning SeDebugPrivilege, SeTcbPrivilege, or SeTakeOwnershipPrivilege.",
    mitre: "T1134 - Access Token Manipulation",
    keyFields: ["SubjectUserName", "PrivilegeList"]
  },
  {
    eventId: "4673",
    name: "Calling privileged service",
    category: "Privilege Use",
    description: "Logged when an application invokes a privileged system service.",
    socRelevance: "Tracks potential exploit maneuvers attempting to abuse native services for lateral movement or code execution.",
    suspiciousWhen: "A standard user application arbitrarily calls privileged local system services repeatedly in a short window.",
    mitre: "T1543 - Create or Modify System Process",
    keyFields: ["Service", "ProcessName"]
  },
  {
    eventId: "4674",
    name: "Attempted operation on a privileged object",
    category: "Privilege Use",
    description: "Logs interactions with privileged objects that bypass normal access controls.",
    socRelevance: "Identifies explicit exploitation or misconfigurations allowing users to bypass DACL constraints.",
    suspiciousWhen: "Occurs in tandem with known local privilege escalation CVEs.",
    mitre: "T1068 - Exploitation for Privilege Escalation",
    keyFields: ["ObjectName", "ProcessName", "PrivilegeList"]
  },
  {
    eventId: "4985",
    name: "Transaction state change",
    category: "System Activity",
    description: "Logs changes in kernel transaction states (NTFS Transactional features).",
    socRelevance: "Used to detect 'Process Doppelgänging' or 'TxF' (Transactional NTFS) code injection bypasses.",
    suspiciousWhen: "Rare in benign IT. Almost always suspicious when paired with unknown binaries, as TxF is heavily abused exclusively by advanced malware.",
    mitre: "T1055 - Process Injection",
    keyFields: ["ProcessName", "TransactionId"]
  },
  {
    eventId: "4691",
    name: "Indirect access to an object was requested",
    category: "Object Access",
    description: "Access requested indirectly through ALPC or other inter-process mechanisms.",
    socRelevance: "Used in advanced privilege escalations navigating through COM objects or RPC calls.",
    suspiciousWhen: "Associated with ALPC exploitation techniques (e.g., Print Spooler vulnerabilities).",
    mitre: "T1068 - Exploitation for Privilege Escalation",
    keyFields: ["ObjectName", "ProcessName"]
  },

  // --- EXISTING PERSISTENCE & ACCOUNTS ---
  {
    eventId: "4697",
    name: "A service was installed in the system",
    category: "System Activity",
    description: "Recorded in the Security log whenever a new service is installed on the system, indicating a permanent background task.",
    socRelevance: "The Security log equivalent to Event ID 7045. It accurately details the user context that installed the service, tracking back to the adversary.",
    suspiciousWhen: "Any unverified service installation. Particularly suspicious if the ImagePath executes a payload in a temp directory, contains encoded PowerShell strings, or points to a non-standard executable.",
    mitre: "T1543.003 - Create or Modify System Process: Windows Service",
    keyFields: ["ServiceName", "ServiceFileName", "SubjectUserName"]
  },
  {
    eventId: "4698",
    name: "A scheduled task was created",
    category: "Persistence",
    description: "Triggered when a user or process registers a new scheduled task in Windows Task Scheduler.",
    socRelevance: "A prime method used by Advanced Persistent Threats (APTs) and Ransomware operators to maintain persistence and execute payloads systematically. Any task creation on critical servers should be vigorously verified.",
    suspiciousWhen: "Tasks scheduled to run as 'SYSTEM' created by non-standard admins. Tasks pointing to temporary user profiles, unrecognized scripts (.vbs, .ps1, .bat), or binaries dropped onto disk randomly.",
    mitre: "T1053.005 - Scheduled Task/Job: Scheduled Task",
    keyFields: ["TaskName", "SubjectUserName", "ClientProcessId"]
  },
  
  // --- NEW SCHEDULED TASKS ---
  {
    eventId: "4699",
    name: "A scheduled task was deleted",
    category: "Persistence",
    description: "A scheduled task was explicitly deleted from the system.",
    socRelevance: "Attackers delete their persistence mechanisms right after establishing an interactive session to hide their tracks.",
    suspiciousWhen: "A task is created (4698), executed, and deleted (4699) all within the exact same minute.",
    mitre: "T1070 - Indicator Removal on Host",
    keyFields: ["TaskName", "SubjectUserName"]
  },
  {
    eventId: "4700",
    name: "A scheduled task was enabled",
    category: "Persistence",
    description: "A disabled scheduled task was abruptly enabled.",
    socRelevance: "Sleeping persistence. Attackers leave dormant tasks and only enable them during active campaigns.",
    suspiciousWhen: "A dormant task referencing an obscure or seemingly innocuous script is enabled by an interactive process.",
    mitre: "T1053 - Scheduled Task/Job",
    keyFields: ["TaskName", "SubjectUserName"]
  },
  {
    eventId: "4701",
    name: "A scheduled task was disabled",
    category: "Persistence",
    description: "A scheduled task was manually disabled.",
    socRelevance: "Attackers might disable legitimate security/update tasks to prevent patch deployments or AV updates.",
    suspiciousWhen: "Windows Defender, SCCM, or critical Update scheduled tasks are explicitly disabled.",
    mitre: "T1562.001 - Impair Defenses: Disable or Modify Tools",
    keyFields: ["TaskName", "SubjectUserName"]
  },
  {
    eventId: "4702",
    name: "A scheduled task was updated",
    category: "Persistence",
    description: "A scheduled task had its triggers, action, or context updated.",
    socRelevance: "Instead of creating a suspicious new task, an attacker modifies an existing legitimate task (like GoogleUpdateTask) to execute malware instead.",
    suspiciousWhen: "The action parameter of a known trusted scheduled task changes from a signed binary to a PowerShell script or a temp executable.",
    mitre: "T1053 - Scheduled Task/Job",
    keyFields: ["TaskName", "SubjectUserName"]
  },
  {
    eventId: "5051",
    name: "File was virtualized",
    category: "System Activity",
    description: "UAC File Virtualization occurred. A standard user attempted to write to a protected location (like Program Files) and it was virtualized to their VirtualStore.",
    socRelevance: "Reveals legacy or poorly written malware attempting to forcefully dump files into administrative directories without UAC rights.",
    suspiciousWhen: "Unknown binaries triggering high volumes of virtualization warnings when trying to overwrite core OS executables.",
    mitre: "T1548 - Abuse Elevation Control Mechanism",
    keyFields: ["ProcessName", "FileName"]
  },

  // --- ACCOUNTS (EXISTING + ENUMERATION) ---
  {
    eventId: "4720",
    name: "A user account was created",
    category: "Account Management",
    description: "Logs the successful creation of a local or domain user account.",
    socRelevance: "Attackers often create local admin accounts or backdoor domain accounts to maintain covert access independent of initially compromised sessions.",
    suspiciousWhen: "Accounts created entirely outside of authorized workflows. Account names containing random strings (e.g., 'adm_xk92') or mimicking default vendor names.",
    mitre: "T1136.001 - Create Account: Local Account",
    keyFields: ["TargetUserName", "SubjectUserName"]
  },
  {
    eventId: "4722",
    name: "A user account was enabled",
    category: "Account Management",
    description: "Generated whenever an administrator or process re-enables an account that was previously disabled.",
    socRelevance: "Adversaries may enumerate disabled accounts (such as ex-employee profiles) and re-enable them because they often go unmonitored.",
    suspiciousWhen: "A previously permanently disabled account (e.g., a former employee or an ancient service account) is suddenly re-enabled without a corresponding Change Control ticket.",
    mitre: "T1098 - Account Manipulation",
    keyFields: ["TargetUserName", "SubjectUserName"]
  },
  {
    eventId: "4724",
    name: "An attempt was made to reset an account's password",
    category: "Account Management",
    description: "Logs an administrative reset of a user's password, irrespective of whether the administrator knew the previous password.",
    socRelevance: "Crucial for identifying attackers who possess Account Operator privileges forcefully resetting a CEO or Domain Admin's password.",
    suspiciousWhen: "A high-privileged account (Domain Admin) password is reset by a non-standard tier account, or reset during bizarre hours.",
    mitre: "T1098 - Account Manipulation",
    keyFields: ["TargetUserName", "SubjectUserName"]
  },
  {
    eventId: "4732",
    name: "A member was added to a security-enabled local group",
    category: "Account Management",
    description: "Recorded when an account is added to a high-privileged local group, most notably 'Administrators'.",
    socRelevance: "Privilege Escalation indicator. If an attacker gains initial access, they may attempt to add their compromised user to the local Admins group.",
    suspiciousWhen: "Any addition to the 'Administrators' or 'Backup Operators' group that is undocumented.",
    mitre: "T1098 - Account Manipulation",
    keyFields: ["MemberName", "TargetUserName"]
  },
  {
    eventId: "4738",
    name: "A user account was changed",
    category: "Account Management",
    description: "Tracks any modifications made to a user account.",
    socRelevance: "Critical for detecting rogue administrators attacking SPNs or disabling MFA attributes.",
    suspiciousWhen: "Unexpected changes to the 'UserAccountControl' flags, like disabling 'Password Required'.",
    mitre: "T1098 - Account Manipulation",
    keyFields: ["TargetUserName", "ChangedAttributes"]
  },
  {
    eventId: "4798",
    name: "A user's local group membership was enumerated",
    category: "Account Management",
    description: "A process requested the exact list of groups a specific user belongs to.",
    socRelevance: "Reconnaissance. Attackers use this to map out who the admins are on a compromised endpoint.",
    suspiciousWhen: "Cmd.exe 'net user' queries or BloodHound ingestors triggering massive blocks of 4798s in seconds.",
    mitre: "T1069.001 - Permission Groups Discovery: Local Groups",
    keyFields: ["TargetUserName", "ProcessName"]
  },
  {
    eventId: "4799",
    name: "A security-enabled local group membership was enumerated",
    category: "Account Management",
    description: "Logged whenever a process enumerates the members of a local group (like the local Administrators group).",
    socRelevance: "Highly indicative of internal reconnaissance. Tools like BloodHound trigger this event heavily.",
    suspiciousWhen: "Repeated executions originating from native binaries like cmd.exe tracking back to a non-administrator user.",
    mitre: "T1069.001 - Permission Groups Discovery: Local Groups",
    keyFields: ["TargetUserName", "SubjectUserName"]
  },
  
  // --- KERBEROS & SHARES (EXISTING) ---
  {
    eventId: "4768",
    name: "A Kerberos authentication ticket (TGT) was requested",
    category: "Kerberos",
    description: "Fires on Domain Controllers holding the KDC role every time a user requests a Ticket Granting Ticket (TGT).",
    socRelevance: "Used to hunt for Overpass-the-Hash or Golden Ticket anomalies.",
    suspiciousWhen: "The TicketEncryptionType is downgraded to 0x17 (RC4). TGT request from an unusual IP Address.",
    mitre: "T1558 - Steal or Forge Kerberos Tickets",
    keyFields: ["TargetUserName", "IpAddress", "TicketEncryptionType"]
  },
  {
    eventId: "4769",
    name: "A Kerberos service ticket was requested",
    category: "Kerberos",
    description: "Triggered whenever an account requests access to a specific service (using a TGT to get a TGS).",
    socRelevance: "The definitive log for detecting 'Kerberoasting' operations aiming to crack SPN tickets offline.",
    suspiciousWhen: "A single IP address requests an exceptionally high number of TGS tickets targeting SPN entries with RC4 encryption (0x17) within a few minutes.",
    mitre: "T1558.003 - Kerberoasting",
    keyFields: ["TargetUserName", "ServiceName", "TicketOptions"]
  },
  {
    eventId: "5140",
    name: "A network share object was accessed",
    category: "File Share",
    description: "Logged repeatedly when a user successfully connects to a network share.",
    socRelevance: "Tracking internal recon. Crucial for detecting automated lateral movement tools enumerating IPC$.",
    suspiciousWhen: "Rapid, sequential accesses to the IPC$, ADMIN$, or C$ shares across multiple endpoints from a single source IP.",
    mitre: "T1021.002 - Remote Services",
    keyFields: ["ShareName", "SubjectUserName", "IpAddress"]
  },
  {
    eventId: "5142",
    name: "A network share object was added",
    category: "File Share",
    description: "Logs the creation of a new network share on a machine.",
    socRelevance: "Attackers may create administrative network shares to exfiltrate vast amounts of data or to pivot laterally.",
    suspiciousWhen: "Shares are created pointing directly to the root C:\\ directory, containing the word 'admin', or mapped with universally writable permissions.",
    mitre: "T1021.002 - Remote Services: SMB/Windows Admin Shares",
    keyFields: ["ShareName", "ShareLocalPath", "SubjectUserName"]
  },
  {
    eventId: "4663",
    name: "An attempt was made to access an object",
    category: "File Access",
    description: "Generated whenever a specific file, registry key, or object is accessed.",
    socRelevance: "Essential for File Integrity Monitoring (FIM). Used to catch adversaries targeting the SAM database or dumping LSASS.",
    suspiciousWhen: "A non-system process attempts to read the LSASS.exe memory boundary, indicating credential dumping.",
    mitre: "T1005 - Data from Local System",
    keyFields: ["ObjectName", "ProcessName", "AccessMask"]
  },
  
  // --- HIGH CRITICALITY WINDOWS SERVER / AUDITING ---
  {
    eventId: "1100",
    name: "The event logging service has shut down",
    category: "Defense Evasion",
    description: "The core OS logging service cleanly shut down.",
    socRelevance: "A massive blind spot. If Logging is off, nothing is recorded.",
    suspiciousWhen: "Any time this happens outside of legitimate server reboots.",
    mitre: "T1562.002 - Impair Defenses: Disable Windows Event Logging",
    keyFields: []
  },
  {
    eventId: "1101",
    name: "Audit events have been dropped by the transport",
    category: "Defense Evasion",
    description: "The OS generated audit records but could not write them (e.g., disk full, processor overloaded).",
    socRelevance: "An attacker could perform a local Denial of Service (DoS) against the logging mechanisms to force dropped packets.",
    suspiciousWhen: "Spikes of 1101s happening during intense PowerShell execution or anomalous disk usage.",
    mitre: "T1562.002 - Impair Defenses: Disable Windows Event Logging",
    keyFields: []
  },
  {
    eventId: "1102",
    name: "The audit log was cleared",
    category: "Defense Evasion",
    description: "Generated when the Windows Security Event Log is manually or programmatically cleared.",
    socRelevance: "A huge red flag. Adversaries consistently wipe logs to cover their tracks before disconnecting.",
    suspiciousWhen: "Almost ALWAYS suspicious unless correlated identically with an approved orchestration tool.",
    mitre: "T1070.001 - Indicator Removal on Host: Clear Windows Event Logs",
    keyFields: ["SubjectUserName"]
  },
  {
    eventId: "1104",
    name: "The security Log is now full",
    category: "Defense Evasion",
    description: "The hard limit for the Security Log file size was reached, and it's not set to overwrite automatically.",
    socRelevance: "Ties directly into log-flooding attacks where an adversary purposely generates gigabytes of fake events to flush out their tracks.",
    suspiciousWhen: "Anytime it occurs unexpectedly on properly managed SIEM endpoints.",
    mitre: "T1562 - Impair Defenses",
    keyFields: []
  },
  {
    eventId: "4618",
    name: "Monitored security event pattern occurred",
    category: "System Activity",
    description: "Usually tied to Advanced Audit Policy tracing.",
    socRelevance: "Used by internal anomaly detectors.",
    suspiciousWhen: "When triggered repeatedly around highly restricted assets.",
    mitre: "T1078 - Valid Accounts",
    keyFields: ["PatternId"]
  },
  {
    eventId: "4649",
    name: "Potential replay attack detected",
    category: "Logon",
    description: "A Kerberos replay attack was detected by the network infrastructure.",
    socRelevance: "Extremely rare in modern environments unless an active attacker is replaying intercepted tickets (Pass the Ticket).",
    suspiciousWhen: "Any time it triggers, it warrants top-tier incident response escalation.",
    mitre: "T1558.004 - Pass the Ticket",
    keyFields: ["SubjectUserName", "IpAddress"]
  },
  {
    eventId: "4719",
    name: "Change to system audit policy",
    category: "Defense Evasion",
    description: "Audit policies dictate what gets logged (e.g. Audit Process Creation). Changes here drastically alter visibility.",
    socRelevance: "Attackers often type 'auditpol /clear' or modify advanced audit policies to shut down logging of specific activities they are about to execute.",
    suspiciousWhen: "A policy changes directly on a server rather than propagating down centrally via GPO. Changing 'Audit Process Creation' to 'No Auditing'.",
    mitre: "T1562.002 - Disable Windows Event Logging",
    keyFields: ["SubjectUserName", "AuditPolicyChange"]
  },
  {
    eventId: "4765",
    name: "SID History added to an account",
    category: "Account Management",
    description: "SID History allows an account to assume the privileges of another account (often used in domains migrations).",
    socRelevance: "Core building block of a 'Golden Ticket' or SID History Injection attack. An attacker adds the 'Enterprise Admins' SID to a normal user account to maintain covert persistence.",
    suspiciousWhen: "Any occurrence outside of a formally declared Active Directory Domain Migration window.",
    mitre: "T1134.005 - SID-History Injection",
    keyFields: ["TargetUserName", "SidHistory"]
  },
  {
    eventId: "4766",
    name: "Failed attempt to add SID History",
    category: "Account Management",
    description: "Attempted but failed injection of SID history.",
    socRelevance: "Shows an explicit attempt to inject administrative SIDs, catching an attacker who lacks the necessary privileges or failed the API call.",
    suspiciousWhen: "Immediately escalate. Clear cut evidence of Domain dominance attempts.",
    mitre: "T1134.005 - SID-History Injection",
    keyFields: ["TargetUserName"]
  },
  {
    eventId: "4794",
    name: "Attempt at setting Directory Services Restore Mode",
    category: "Account Management",
    description: "DSRM is a special mode used to repair Active Directory. The DSRM Administrator password is often highly coveted.",
    socRelevance: "Detects attempts to alter or interact with DSRM configurations, a behavior heavily tied to DC shadow / skeleton key attacks.",
    suspiciousWhen: "Always suspicious unless explicitly triggered by Senior AD Admins resolving a domain catastrophe.",
    mitre: "T1098 - Account Manipulation",
    keyFields: ["SubjectUserName"]
  },
  {
    eventId: "4897",
    name: "Role separation enabled",
    category: "System Activity",
    description: "Security setting applied natively.",
    socRelevance: "Indicates deep AD tier model infrastructure changes.",
    suspiciousWhen: "Changes occurring outside of active directory engineering team windows.",
    mitre: "T1098 - Account Manipulation",
    keyFields: ["SubjectUserName"]
  },
  {
    eventId: "4964",
    name: "Special groups assigned new logon",
    category: "Logon",
    description: "Special groups (like Admins) authenticated.",
    socRelevance: "Can be configured to aggressively alert whenever Domain Admins log into systems they shouldn't.",
    suspiciousWhen: "A Domain Admin logs into a standard tier user endpoint (Tier 2).",
    mitre: "T1078 - Valid Accounts",
    keyFields: ["TargetUserName", "IpAddress"]
  },
  {
    eventId: "5124",
    name: "Update to security setting on OCSP Responder Service",
    category: "System Activity",
    description: "Certificate infrastructure modification.",
    socRelevance: "Manipulation of PKI infrastructure. Tied heavily into advanced attacks like stealing ADCS (Active Directory Certificate Services) assets.",
    suspiciousWhen: "Modifications to OCSP made from untrusted network ranges.",
    mitre: "T1649 - Steal or Forge Authentication Certificates",
    keyFields: ["SubjectUserName"]
  },

  // --- EXISTING SYSMON ENDPOINT HUNTING ---
  {
    eventId: "7045", // Keeping this with sys activity
    name: "A service was installed in the system",
    category: "System Activity",
    description: "Generated by the Service Control Manager when a new Windows Service is embedded into the system.",
    socRelevance: "Frequently observed during rootkit installations, remote execution frameworks, and Ransomware.",
    suspiciousWhen: "The service 'ImagePath' points to a batch file (.bat) or runs from Local AppData.",
    mitre: "T1543.003 - Create or Modify System Process: Windows Service",
    keyFields: ["ServiceName", "ImagePath", "ServiceType", "AccountName"]
  },
  {
    eventId: "Sysmon 1",
    name: "Process creation",
    category: "Process Creation",
    description: "Sysmon's equivalent to 4688 but significantly richer. Includes cryptographic hashes and parent command lines.",
    socRelevance: "The gold standard for endpoint investigation.",
    suspiciousWhen: "Child processes spawning directly from explorer.exe. Parent Image is Winword.exe creating cmd.exe. OriginalFileName doesn't match Image name.",
    mitre: "T1059 - Command and Scripting Interpreter",
    keyFields: ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "Hashes"]
  },
  {
    eventId: "Sysmon 3",
    name: "Network connection",
    category: "Network Activity",
    description: "Logs TCP/UDP connections at the endpoint level, mapping them specifically to processes.",
    socRelevance: "Fills the gap between firewall logs and endpoint logs.",
    suspiciousWhen: "Standard Windows binaries (rundll32.exe, mshta.exe, regsvr32.exe) connecting to the internet over ports like 443 or 80. Command line interpreters communicating with unknown IPs.",
    mitre: "T1071 - Application Layer Protocol",
    keyFields: ["Image", "SourceIp", "DestinationIp", "DestinationPort"]
  },
  {
    eventId: "Sysmon 8",
    name: "CreateRemoteThread",
    category: "Process Injection",
    description: "Detects when a process attempts to create a thread in another, entirely separate process.",
    socRelevance: "Directly detects Process Injection. Attackers do this to hide their malware deep inside legitimately running system processes like explorer.exe.",
    suspiciousWhen: "An unknown or unsigned executable injects a thread into a highly privileged system binary (like lsass.exe, winlogon.exe, or svchost.exe).",
    mitre: "T1055 - Process Injection",
    keyFields: ["SourceImage", "TargetImage", "StartAddress"]
  },
  {
    eventId: "Sysmon 11",
    name: "FileCreate",
    category: "System Activity",
    description: "Triggered whenever a file is successfully created or overwritten on the endpoint disk.",
    socRelevance: "Used to detect malware payloads dropping to disk or ransomware encrypting files.",
    suspiciousWhen: "Executable files (.exe, .dll, .vbs) created in Public, Temp, or AppData directories. .aspx files appearing out of thin air in IIS folders.",
    mitre: "T1105 - Ingress Tool Transfer",
    keyFields: ["Image", "TargetFilename", "CreationUtcTime"]
  },
  {
    eventId: "Sysmon 22",
    name: "DNSEvent (DNS query)",
    category: "Network Activity",
    description: "Logs Domain Name System (DNS) queries made by processes on the endpoint.",
    socRelevance: "Identifies malware Beaconing when C2 servers use Domain Generation Algorithms (DGA) or dynamic DNS.",
    suspiciousWhen: "DNS queries pointing to high-entropy domain names (e.g., kj2x9k.com) requested by suspicious binaries like powershell.exe.",
    mitre: "T1568 - Dynamic Resolution",
    keyFields: ["Image", "QueryName", "QueryResults"]
  },

  // --- MICROSOFT DEFENDER ANTIVIRUS EVENTS ---
  {
    eventId: "MDAV 1002/1003",
    name: "Scan Stopped or Paused",
    category: "Antivirus",
    description: "A Microsoft Defender Antivirus scan was intentionally stopped (1002) or paused (1003) before it could complete.",
    socRelevance: "Antivirus evasion metric.",
    suspiciousWhen: "An attacker with local admin rights terminates AV scans purposefully to prevent their drops from being quarantined.",
    mitre: "T1562.001 - Disable or Modify Tools",
    keyFields: ["ScanType", "User"]
  },
  {
    eventId: "MDAV 1005",
    name: "Malware Scan Failed",
    category: "Antivirus",
    description: "The AV engine crashed or failed to complete a scan.",
    socRelevance: "Could indicate engine corruption, a bad signature update, or an adversary intentionally corrupting Defender DLLs.",
    suspiciousWhen: "Correlates directly with service installation events from unknown binaries attempting to disable Defender drivers.",
    mitre: "T1562.001 - Disable or Modify Tools",
    keyFields: ["ErrorCode", "ErrorDescription"]
  },
  {
    eventId: "MDAV 1006 / 1116",
    name: "Malware or Unwanted Software Detected",
    category: "Antivirus",
    description: "Defender successfully detected a malicious file or behavior on the endpoint.",
    socRelevance: "The primary AV alert. Provides the exact malware signature name (e.g., Trojan:Win32/CobaltStrike.A).",
    suspiciousWhen: "Always critical. Especially suspicious if multiple endpoints report the exact same obscure malware signature concurrently (Worm behavior).",
    mitre: "T1105 - Ingress Tool Transfer",
    keyFields: ["ThreatName", "Severity", "Path"]
  },
  {
    eventId: "MDAV 1007 / 1117",
    name: "Action to protect system performed",
    category: "Antivirus",
    description: "Defender took action (Quarantine/Remove) against a detected threat successfully.",
    socRelevance: "Confirms the AV successfully mitigated the threat without requiring immediate manual SOC intervention.",
    suspiciousWhen: "Review the 'Path'. If the malware continually reinstalls and is removed every 5 minutes, it indicates an active, unmitigated persistence mechanism (like WMI event subscriptions) is constantly redeploying the dropper.",
    mitre: "T1059 - Command and Scripting",
    keyFields: ["Action", "ThreatName"]
  },
  {
    eventId: "MDAV 1008 / 1118",
    name: "Action to protect system failed",
    category: "Antivirus",
    description: "Defender detected malware but FAILS to quarantine or remove it.",
    socRelevance: "CRITICAL ALERT. Requires extreme immediate SOC response. The malware is active, recognized, and actively preventing removal.",
    suspiciousWhen: "Always absolutely critical. Means the Defender engine is outmatched by ring-0 rootkits or file locks.",
    mitre: "T1562.001 - Disable or Modify Tools",
    keyFields: ["ThreatName", "ErrorCode"]
  },
  {
    eventId: "MDAV 1009",
    name: "Item restored from quarantine",
    category: "Antivirus",
    description: "A previously quarantined file was explicitly trusted and restored to disk.",
    socRelevance: "Attackers who crack Local Admin will restore their quarantined payloads so they can execute them.",
    suspiciousWhen: "Occurs outside of an explicit SOC or IT whitelist request. Rogue admins unblocking Mimikatz.",
    mitre: "T1562 - Impair Defenses",
    keyFields: ["ThreatName", "Path"]
  },
  {
    eventId: "MDAV 1012",
    name: "Unable to delete item in quarantine",
    category: "Antivirus",
    description: "Defender failed to clean out the quarantine directory.",
    socRelevance: "System hygiene issue or directory permission corruption.",
    suspiciousWhen: "Repeated failures indicating AV directory tampering.",
    mitre: "T1562 - Impair Defenses",
    keyFields: ["ErrorCode"]
  },
  {
    eventId: "MDAV 1015",
    name: "Suspicious behavior detected",
    category: "Antivirus",
    description: "Used heavily by Defender Behavioral heuristics and ASR (Attack Surface Reduction) rules.",
    socRelevance: "Catches polymorphic malware or 0-days that don't have static signatures but perform inherently dangerous actions.",
    suspiciousWhen: "ASR rules block Office apps (Word/Excel) from spawning child processes (macros), preventing phishing execution.",
    mitre: "T1204 - User Execution",
    keyFields: ["BehaviorName", "ProcessName"]
  },
  {
    eventId: "MDAV 1119",
    name: "Critical error occurred when taking action",
    category: "Antivirus",
    description: "Severe engine failure during threat remediation.",
    socRelevance: "Identifies compromised endpoints that require full reimaging due to AV driver destruction.",
    suspiciousWhen: "Error codes map specifically to tampered registry keys or unhooked AV API drivers.",
    mitre: "T1562.001 - Disable or Modify Tools",
    keyFields: ["ErrorCode"]
  }
];
