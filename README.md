# 🛡️ WAZUH-Sentinel-AD : Active Directory Ultimate rules for Wazuh

<img src="./img/wazuh_sentinel_ad4.png"/>

![Wazuh](https://img.shields.io/badge/Wazuh-4.3%2B-blue) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red) ![License](https://img.shields.io/badge/license-DRL%201.1-green)
## Description

59 règles Wazuh pour détecter les attaques contre **Active Directory**. Elles s'appuient sur les journaux Sécurité des DC, Sysmon et PowerShell, avec un mapping MITRE ATT&CK.

Elles complètent le ruleset standard de Wazuh sans le dupliquer : chaque règle est rattachée à un parent Windows officiel (`60103`, `61603`, …) et a été validée sur des scénarios d'attaque réels et sur de l'activité légitime de DC.

## Couverture

| Tactique | Détections (ID) | MITRE |
|---|---|---|
| **Credential Access** | DCSync par un compte non-DC (410100) · Kerberoasting RC4/DES unitaire et massif (410101-102) · AS-REP roasting (410103) · ticket forgé Golden/Silver/Diamond (410104) · kerbrute userenum (410106) · password spraying Kerberos et NTLM (410108-109) · Mimikatz, Rubeus, SharpHound, Certify… y compris renommés (410110-112) · dump LSASS comsvcs/procdump et accès Sysmon 10 (410113-114) · vol NTDS.dit et SAM via ntdsutil, VSS, esentutl, reg save (410115-116) · GPP cpassword (410117) · variante 4688 sans Sysmon (410118) | T1003.001/.002/.003/.006, T1558.001/.003/.004, T1110.003, T1552.006 |
| **Privilege Escalation / Persistence** | Groupes privilégiés par SID : DA, EA, Schema, GPCO, Key Admins, Opérateurs (410120) · DnsAdmins et Exchange (410121) · retrait de Protected Users (410122) · ACE DCSync sur le domaine (410123) · AdminSDHolder (410124) · RBCD (410125) · Shadow Credentials (410126) · SPN ajouté sur un utilisateur (410127) · délégation contrainte (410128) · GPO modifiée (410129-130) · UAC dangereux DONT_REQ_PREAUTH, TRUSTED_FOR_DELEGATION… (410131-132) · SID History (410133) · DSRM (410134) · noPac (410135) · Zerologon (410136) · MachineAccountQuota (410137) · ADCS ESC1/ESC6 (410138) · DnsAdmins ServerLevelPluginDll (410139) · tâche planifiée suspecte (410140) · driver non signé ou BYOVD (410142-143) | T1098, T1134.001/.005, T1222.001, T1484.001, T1556, T1649, T1068, T1210 |
| **Lateral Movement / Execution** | Pass-the-Hash logon 9 seclogo (410150) · service PsExec ou Impacket (410151-152) · Impacket wmiexec/dcomexec/atexec (410153) · exécutable déposé sur ADMIN$/C$ (410154) · PowerShell cradle, encodé, ScriptBlock offensif (410155-158) · LOLBins certutil, bitsadmin, mshta, regsvr32 (410159) | T1550.002, T1569.002, T1047, T1021.002, T1059.001, T1105, T1218 |
| **Discovery** | BloodHound par arguments (410170) · trusts, DC, groupes privilégiés (410171) · reconnaissance en rafale (410172) · AdFind renommé (410173) | T1087.002, T1069.002, T1482 |
| **Defense Evasion** | Journal Sécurité effacé (410180) · autres journaux effacés (410181) · wevtutil et auditpol (410182) | T1070.001, T1562.002 |

Niveaux utilisés : **15** = compromission quasi certaine, **12-14** = attaque probable, **10** = suspect, **6-8** = traçabilité. Les niveaux 6-8 sont à corréler dans le dashboard.

## Installation

```bash
# 1. Déployer
sudo cp ad_sentinel_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/ad_sentinel_rules.xml   # root:ossec sur les versions < 4.3
sudo chmod 660 /var/ossec/etc/rules/ad_sentinel_rules.xml

# 2. Vérifier puis redémarrer
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

Le dossier `etc/rules/` est chargé automatiquement : il n'y a pas besoin de `<rule_file>` dans `ossec.conf`.

### Vérifier sur votre manager

```bash
sudo /var/ossec/bin/wazuh-logtest
# collez un événement eventchannel JSON (format archives.json) : la phase 3 doit afficher la règle 4101xx
```

## ⚠️ Prérequis de journalisation (sans eux, rien ne remonte)

### 1. Agent Wazuh sur les DC (`ossec.conf`)
Par défaut, l'agent **ne collecte ni Sysmon ni PowerShell** et **exclut le 5145**. Ajoutez :

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Pour le 5145, **modifiez le bloc `Security` existant** plutôt que d'en ajouter un second (une même `location` ne peut être déclarée qu'une fois). Cette requête ne laisse passer que les partages admin, car le 5145 est très volumineux :

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
  <query>Event[System[EventID != 5156 and EventID != 5447 and EventID != 4656 and EventID != 4658 and EventID != 4663 and EventID != 4660 and EventID != 4670 and EventID != 4690 and EventID != 4703 and EventID != 4907 and EventID != 5152 and EventID != 5157] and (System[EventID != 5145] or EventData[Data[@Name='ShareName']='\\*\ADMIN$' or Data[@Name='ShareName']='\\*\C$'])]</query>
</localfile>
```

Testez la requête sur le DC avant de la déployer : `wevtutil qe Security /q:"<requête>" /c:5 /rd:true /f:text`.

### 2. Stratégie d'audit avancée (GPO « Default Domain Controllers Policy »)

| Sous-catégorie | Événements | Règles |
|---|---|---|
| Account Logon > Kerberos Authentication Service (S/F) | 4768, 4771 | 410103-108 |
| Account Logon > Kerberos Service Ticket Operations (S/F) | 4769 | 410101-104 |
| Account Management > Security Group / User / Computer Account Mgmt (S) | 4728/32/56, 4738, 4741/42, 4765, 4781, 4794 | 410120-137 |
| DS Access > Directory Service Access (S) | 4662 | 410100 |
| DS Access > Directory Service Changes (S) | 5136 | 410123-130 |
| Logon/Logoff > Logon (S/F) | 4624, 4625 | 410109, 410150 |
| Detailed Tracking > Process Creation (S) + GPO « Include command line » | 4688 | 410118 |
| Object Access > Detailed File Share (S) | 5145 | 410154 |
| System > Security System Extension (S) | 4697 | 410152 |
| Object Access > Certification Services (S/F), **sur la CA** | 4886/4887 | 410138 |

### 3. SACL (indispensables pour 4662/5136)
- **Racine du domaine** : audit *Success* pour *Everyone* sur les droits étendus *Replicating Directory Changes* / *All* / *In Filtered Set*, plus *Write all properties* et *Modify permissions*.
- **CN=AdminSDHolder,CN=System** et **CN=Policies,CN=System** : *Write all properties* et *Modify permissions*.
- **OU utilisateurs/ordinateurs** : écriture de `servicePrincipalName`, `msDS-KeyCredentialLink`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-AllowedToDelegateTo`.

### 4. Sysmon et PowerShell
- Sysmon avec une configuration qui journalise au minimum les ID 1, 6, 10 (TargetImage lsass.exe), 11 et 20, par exemple [olafhartong/sysmon-modular](https://github.com/olafhartong/sysmon-modular).
- *PowerShell Script Block Logging* activé par GPO (4104).

## Ajustements à faire chez vous
- **410137** : ajoutez vos comptes de jonction au domaine dans le `negate` (`^svc_join$` par défaut).
- **410114** : ajoutez votre EDR ou antivirus s'il lit la mémoire de LSASS.
- **410126** : ajoutez votre compte Entra Connect s'il n'est pas préfixé `MSOL_` ou `ADSync`.
- **410101** : si vous avez encore des applications legacy en RC4, excluez leurs `serviceName`. La règle massive 410102 reste active.


## 📄 Licence

Ce projet est sous Detection Rule License (DRL) 1.1 : vous pouvez utiliser et modifier ces règles librement, à condition de créditer l'auteur (Florian Dudaev – WAZUH-Sentinel-AD) :)

## 🙋 Auteur

**Florian Dudaev (aka Dudix)** : [https://github.com/CyberFlooD](https://github.com/CyberFlooD)
