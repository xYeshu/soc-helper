export const queries = [
  {
    id: "q-1",
    name: "Azure Sign-in Failures with Geo Anomalies",
    description: "Detects multiple failed sign-ins from an Azure AD user and highlights anomalies based on geography, which could indicate a distributed brute force or credential stuffing attack.",
    code: `resourcegroupname="Azure AD" AND eventoutcome="FAILURE" AND NOT country="{{country}}" 
| stats count by accountname, sourceaddress, country, useragent 
| top 100 accountname`,
    logSource: "Azure AD",
    useCase: "Detection",
    analystLevel: "L2",
    mitre: "T1110.001 - Brute Force: Password Guessing",
    expectedOutput: "A list of users, their source IPs, the non-standard locations they attempted login from, and the failure count.",
    tuningParameters: [
      { key: "country", default: "United States", label: "Allowed Country", type: "text" }
    ],
    category: "Identity & Access"
  },
  {
    id: "q-2",
    name: "Okta Brute Force Login Detection",
    description: "Identifies classic brute force behavior on Okta endpoints by seeking patterns of high volume failures followed by an optional success within a defined short window.",
    code: `resourcegroupname="Okta" AND baseeventid="user.session.start" AND eventoutcome="FAILURE" 
| stats count by accountname, sourceaddress 
| top 50 accountname`,
    logSource: "Okta",
    useCase: "Detection",
    analystLevel: "L1",
    mitre: "T1110.003 - Brute Force: Password Spraying",
    expectedOutput: "A table aggregating failed logins per IP and user account, focused on top volume offenders.",
    tuningParameters: [
      { key: "time_range", default: "15m", label: "Evaluation Time Range", type: "text" },
      { key: "failed_attempts", default: "10", label: "Min Failed Attempts", type: "number" }
    ],
    category: "Identity & Access"
  },
  {
    id: "q-3",
    name: "Firewall Allowed Port Scan Detection",
    description: "Looks for single external IP addresses scanning multiple distinct ports on the external firewall facing infrastructure within a short timeframe, specifically for allowed traffic.",
    code: `resourcegroupname="Firewall" AND deviceaction="Allowed" 
| stats distinctcount(destinationport) as unique_ports_scanned by sourceaddress 
| top 50 sourceaddress`,
    logSource: "Firewall",
    useCase: "Threat Hunting",
    analystLevel: "Threat Hunter",
    mitre: "T1046 - Network Service Discovery",
    expectedOutput: "A list of source IPs that have connected to a suspiciously high number of distinct ports.",
    tuningParameters: [
      { key: "port_threshold", default: "50", label: "Unique Port Count", type: "number" }
    ],
    category: "Network Security"
  },
  {
    id: "q-4",
    name: "Traffic from Non-US Countries",
    description: "Filters all inbound/outbound traffic by geolocation. Use this to quickly spot communication to/from countries not typical in the organization's baseline.",
    code: `(resourcegroupname="Firewall" OR resourcegroupname="Proxy") AND NOT srccountry="{{allowed_country}}" 
| stats sum(bytesout) as TotalBytes by sourceaddress, destinationaddress, srccountry, deviceaction 
| top 100 sourceaddress`,
    logSource: "Firewall",
    useCase: "Triage",
    analystLevel: "L1",
    mitre: "T1090 - Proxy",
    expectedOutput: "Connections grouped by source, destination, and country, sorted by bandwidth consumed.",
    tuningParameters: [
      { key: "allowed_country", default: "United States", label: "Standard Operations Country", type: "text" }
    ],
    category: "Network Security"
  },
  {
    id: "q-5",
    name: "Suspicious Outbound Traffic Spikes",
    description: "Identifies anomalous spikes in outbound traffic volume from an internal host to external destinations, typically a sign of data exfiltration.",
    code: `resourcegroupname="Firewall" AND direction="outbound" AND sourceaddress="{{internal_subnet}}*" 
| stats sum(bytesout) as top_outbound by sourceaddress 
| top 50 sourceaddress`,
    logSource: "Firewall",
    useCase: "Investigation",
    analystLevel: "L3",
    mitre: "T1048 - Exfiltration Over Alternative Protocol",
    expectedOutput: "Time-series or aggregate points identifying when specific internal hosts exceeded their normalized outbound data transfer limits.",
    tuningParameters: [
      { key: "internal_subnet", default: "10.", label: "Internal Subnet Prefix", type: "text" }
    ],
    category: "Network Security"
  },
  {
    id: "q-6",
    name: "Reconnaissance Scanning Detection",
    description: "Hunts for active directory enumeration or port sweeping operations from a single internal asset against many other internal assets.",
    code: `resourcegroupname="EDR" AND baseeventid="NetworkConnection" AND destinationaddress="{{internal_subnet}}*" 
| stats distinctcount(destinationaddress) as target_count, distinctcount(destinationport) as port_count by sourceaddress, processname 
| top 50 sourceaddress`,
    logSource: "EDR",
    useCase: "Threat Hunting",
    analystLevel: "Threat Hunter",
    mitre: "T1018 - Remote System Discovery",
    expectedOutput: "Internal assets (and root processes) that touched a massive number of other unique internal IPs or ports.",
    tuningParameters: [
      { key: "internal_subnet", default: "10.", label: "Internal Subnet Prefix", type: "text" }
    ],
    category: "Threat Hunting"
  },
  {
    id: "q-7",
    name: "Rare Process Execution",
    description: "Detects processes executing in the environment that appear extremely rarely, helping isolate zero-days, novel malware, or rogue admin tools.",
    code: `resourcegroupname="EDR" AND baseeventid="ProcessCreate" AND NOT processpath="*\\\\Windows\\\\System32\\\\*" AND NOT processpath="*\\\\Program Files\\\\*" 
| stats count, distinctcount(destinationhostname) as unique_hosts by processname, processhash, processpath 
| rare processname`,
    logSource: "EDR",
    useCase: "Investigation",
    analystLevel: "L2",
    mitre: "T1059 - Command and Scripting Interpreter",
    expectedOutput: "List of highly anomalous process hashes with standard OS directories excluded.",
    tuningParameters: [],
    category: "Endpoint / EDR"
  },
  {
    id: "q-8",
    name: "Multiple Failed MFA Attempts",
    description: "Flags when a user repeatedly fails Multi-Factor Authentication within a short window, heavily indicating an adversary possesses the password but is blocked by MFA.",
    code: `(resourcegroupname="Azure AD" OR resourcegroupname="Okta") AND (eventoutcome="MFA_CHALLENGE_FAILED" OR eventoutcome="FAILURE") AND transactionstring1="*MFA*"
| stats count as mfa_failures by accountname, sourceaddress, useragent 
| top 20 accountname`,
    logSource: "Azure AD",
    useCase: "Detection",
    analystLevel: "L1",
    mitre: "T1621 - Multi-Factor Authentication Request Generation",
    expectedOutput: "Users experiencing anomalous amounts of MFA failures along with the offending IPs and User Agents.",
    tuningParameters: [
      { key: "mfa_failure_threshold", default: "3", label: "MFA Failures Limit", type: "number" }
    ],
    category: "Identity & Access"
  }
];
