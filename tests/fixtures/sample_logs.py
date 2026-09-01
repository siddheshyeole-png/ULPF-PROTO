"""Realistic cybersecurity log sample fixtures for ULPF testing."""

# 1. Syslog Samples
SYSLOG_RFC5424_AUTH = (
    '<34>1 2026-08-31T20:15:30.123Z auth-srv01.corp.net sshd 4092 ID47 '
    '[authSession@32473 user="admin" srcIp="192.168.1.50" method="publickey"] '
    'Accepted publickey for admin from 192.168.1.50 port 52140 ssh2'
)

SYSLOG_RFC3164_BSD = (
    'Aug 31 20:15:30 firewall01 sudo[1284]: secops : TTY=pts/1 ; PWD=/home/secops ; '
    'USER=root ; COMMAND=/bin/systemctl restart iptables'
)

# 2. CEF Samples (ArcSight Common Event Format)
CEF_PALOALTO_THREAT = (
    'CEF:0|Palo Alto Networks|PAN-OS|10.1.0|threat|Vulnerability Match|9|'
    'src=10.0.0.15 dst=192.168.1.10 spt=49152 dpt=443 proto=TCP act=blocked '
    'rt=1725134400000 suser=attacker cs1Label=ThreatCategory cs1=ExploitKit '
    'msg="SQL injection vulnerability pattern detected in HTTP header"'
)

CEF_CHECKPOINT_FIREWALL = (
    'CEF:0|Check Point|VPN-1 & FireWall-1|4.1|drop|Drop Packet|5|'
    'src=172.16.0.4 dst=10.0.0.1 spt=1234 dpt=80 proto=TCP deviceDirection=0'
)

# 3. LEEF Samples (IBM QRadar Log Event Extended Format)
LEEF_QRADAR_EVENT = (
    'LEEF:2.0|Microsoft|MSExchange|2019|15307|^|'
    'usrName=alice@corp.net^src=10.1.2.3^dst=10.1.2.1^'
    'devTime=2026-08-31T20:20:00Z^identSrc=10.1.2.3^action=LogonSuccess'
)

LEEF_10_EVENT = (
    'LEEF:1.0|Trend Micro|Deep Security|20.0|4000000|'
    'src=10.20.30.40\tdst=10.20.30.1\tspt=55432\tdpt=22\tproto=TCP\tact=Deny'
)

# 4. XML Samples (Windows Security Event Log 4624)
WINDOWS_EVENT_4624_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" />
    <EventID>4624</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-08-31T20:25:00.0000000Z" />
    <EventRecordID>987654</EventRecordID>
    <Correlation ActivityID="{11223344-5566-7788-99aa-bbccddeeff00}" />
    <Execution ProcessID="684" ThreadID="720" />
    <Channel>Security</Channel>
    <Computer>DC01.corp.contoso.com</Computer>
    <Security />
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="SubjectUserName">DC01$</Data>
    <Data Name="TargetUserSid">S-1-5-21-123456789-987654321-1001</Data>
    <Data Name="TargetUserName">secadmin</Data>
    <Data Name="TargetDomainName">CORP</Data>
    <Data Name="LogonType">10</Data>
    <Data Name="IpAddress">192.168.100.25</Data>
    <Data Name="IpPort">51234</Data>
  </EventData>
</Event>"""

# 5. JSON Samples (AWS CloudTrail ConsoleLogin Audit Event)
AWS_CLOUDTRAIL_JSON = """{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAEXAMPLEUSER12345",
    "arn": "arn:aws:iam::123456789012:user/devops-lead",
    "accountId": "123456789012",
    "userName": "devops-lead"
  },
  "eventTime": "2026-08-31T20:28:45Z",
  "eventSource": "signin.amazonaws.com",
  "eventName": "ConsoleLogin",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.25",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
  "responseElements": {
    "ConsoleLogin": "Success"
  },
  "additionalEventData": {
    "MFAUsed": "Yes"
  }
}"""

# 6. CSV / TSV Samples (Zeek Network Connection Log)
ZEEK_CONN_CSV = (
    "ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,service,duration,orig_bytes,resp_bytes,conn_state\n"
    "1725134925.123,C12345,192.168.1.105,49152,10.0.0.5,443,tcp,ssl,0.125,1024,4096,SF\n"
    "1725134926.456,C12346,192.168.1.106,51234,10.0.0.8,53,udp,dns,0.015,64,128,SF"
)
