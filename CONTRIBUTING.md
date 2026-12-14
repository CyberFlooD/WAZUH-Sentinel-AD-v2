# 🤝 Guide de contribution

Bienvenue dans le projet **WAZUH-SENTINEL-AD : Ultimate Rules** !  
Merci de votre intérêt pour contribuer à améliorer ce pack de détection avancée pour Active Directory.

---

## 📌 Objectif du projet

Ce dépôt contient un ensemble de règles Wazuh axées sur la détection des attaques et abus liés à l’environnement **Windows Active Directory**, basées sur le framework **MITRE ATT&CK**.  
Nous visons à créer une **base communautaire robuste, testée et réutilisable**.

---

## 🛠️ Comment contribuer

### 1. 💡 Proposer une règle

Si vous souhaitez ajouter une nouvelle règle :

- 🆕 Ajoutez votre règle dans `ad_sentinel_rules.xml`, dans le bloc de la tactique concernée
- Utilisez un `id` libre dans la plage `410100-410299`
- **Rattachez toujours la règle à un parent Windows** (`if_sid`) : une règle racine ne voit jamais les événements Windows

| Source | Parent à utiliser |
|---|---|
| Security, audit réussi (4624, 4662, 4688, 4728, 4769, 5136, 5145…) | `60103` |
| Security, audit échoué (4625 → `60122`, 4768/4769/4771 en échec) | `60104` |
| Sysmon 1 / 6 / 10 / 11 | `61603` / `61608` / `61612` / `61613` |
| System 7045 | `61138` |
| PowerShell/Operational (4104) | `91801` |

- **Noms de champs en lowerCamelCase** : `win.eventdata.commandLine`, `targetUserName`, `ipAddress`… et non `CommandLine`
- Regex en `type="pcre2"` avec `(?i)` pour ignorer la casse (l'attribut `case_sensitive` n'existe pas)
- Corrélation : `<if_sid>B</if_sid>` + **un seul** `<if_matched_sid>A</if_matched_sid>` + `frequency`/`timeframe`
- Groupes privilégiés : filtrez sur `targetSid` (RID), pas sur le nom (AD localisé)
- Testez la règle avec `/var/ossec/bin/wazuh-logtest` sur un événement d'attaque **et** sur un événement légitime proche
- Format :

```xml
<rule id="410199" level="15">
  <if_sid>61603</if_sid>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)sekurlsa::logonpasswords</field>
  <description>Mimikatz : $(win.eventdata.commandLine) par $(win.eventdata.user)</description>
  <mitre>
    <id>T1003.001</id>
  </mitre>
  <group>mimikatz,</group>
  <options>no_full_log</options>
</rule>
```

### 2. 🐞 Signaler un bug ou un faux positif

Ouvrez une **Issue GitHub** en utilisant le modèle suivant :

```markdown
## Règle concernée
ID : 410116 – Copie de ntds.dit

## Problème observé
Une alerte a été déclenchée alors qu’aucune activité malveillante n’était présente.

## Contexte
- Agent OS : Windows Server 2019
- Utilisateur : backupsvc
- Fichier accédé : C:\Backup\ntds.dit
```

---

## ✅ Checklist avant pull request

- [ ] La règle a un `id` unique et cohérent
- [ ] Elle inclut une description, une tactique MITRE, un groupe et un `level`
- [ ] `wazuh-analysisd -t` ne remonte aucune erreur et la règle se déclenche dans `wazuh-logtest`
- [ ] Elle a un parent Windows (`if_sid`) et des champs en lowerCamelCase
- [ ] Elle respecte la logique de corrélation si nécessaire (`if_sid`, `if_matched_sid`)
- [ ] Elle ne génère pas de faux positifs dans un contexte AD typique

---
