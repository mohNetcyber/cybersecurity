# Insider Lab : rapport d'investigation

## Description du lab

Analyser les traces présentes sur une image disque Linux (journaux, historique Bash, fichiers utilisateur) à l'aide de FTK Imager, afin d'enquêter sur une menace interne et de reconstituer les actions de l'utilisateur.

| Élément | Valeur |
|---|---|
| Catégorie | [Endpoint Forensics](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=endpoint-forensics) |
| Tactiques annoncées | [Execution](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=execution), [Credential Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=credential-access) |
| Outil | [FTK Imager](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=ftk-imager) |
| Archive | `64-insider.zip` (mot de passe : `cyberdefenders.org`) |

### Contenu de l'archive

```text
temp_extract_dir\c46-FirstHack\
├── FirstHack.ad1        (image logique)
└── FirstHack.ad1.txt    (journal d'acquisition)
```

## Principe de l'investigation

Une menace interne utilise des accès souvent légitimes. On la détecte moins par l'intrusion elle-même que par les **traces d'activité** : commandes, téléchargements, fichiers créés et authentifications. On travaille sur une image, sans modifier la source, et on recoupe plusieurs artefacts avant de conclure (NIST SP 800-86, ISO/IEC 27037).

```text
Image AD1 ──► Vérification d'intégrité ──► Extraction des artefacts
                                                    │
     Rapport ◄── Corrélation (ATT&CK, IOC) ◄────────┘
```

| Artefact | Ce qu'il apporte | Limite |
|---|---|---|
| `.bash_history` | Commandes saisies | Sans horodatage par défaut, modifiable |
| `/var/log/auth.log` | Authentifications, `su`, `sudo` | Rotation, effacement possible |
| `/var/log/apache2/` | Activité du serveur web | Un fichier vide ne prouve pas tout à lui seul |
| `.msf4/history` | Commandes saisies dans `msfconsole` | Sans résultats ni dates |
| `.msf4/logs/framework.log` | Erreurs horodatées de Metasploit | Les succès n'y sont généralement pas notés |
| Fichiers utilisateur | Intentions, outils, preuves | Leur présence ne prouve pas leur exécution |

## Ouverture de l'image

Nous utilisons **FTK Imager** pour ouvrir `FirstHack.ad1`. L'AD1 est un format propriétaire d'image logique, principalement pris en charge par l'écosystème FTK.

Étapes : `File` → `Add Evidence Item` → `Image File`, puis sélectionner le fichier.

![[image-fichier-firsthack.png]]

> **Bonne pratique :** consulter `FirstHack.ad1.txt` et comparer les empreintes d'acquisition avec une vérification de l'image.

### Arborescence de l'image

![[arborescence-image.png]]

---

## Questions

### Question 1 : quelle distribution Linux est utilisée sur cette machine ?

![[q1-reponse.png]]

**Réponse : `Kali`**

On le confirme avec le fichier `syslog`, qui enregistre le démarrage du système.

![[q1-2eme-preuve.png]]

### Question 2 : quelle est l'empreinte MD5 du fichier `access.log` d'Apache ?

![[Pasted image 20261213011556.png]]

**Réponse : `d41d8cd98f00b204e9800998ecf8427e`**

L'empreinte est visible dans les propriétés du fichier.

> **À retenir :** c'est le MD5 d'un **fichier vide** (0 octet). Ce n'est donc pas un IOC.

### Question 3 : quel est le nom de l'outil de vol d'identifiants téléchargé ?

![[q3-reponse.png]]

**Réponse : `mimikatz_trunk.zip`**

L'archive se trouve dans le dossier de téléchargement de `root`. Mimikatz permet d'extraire des identifiants de la mémoire d'un système **Windows** (notamment du processus LSASS). Ces identifiants peuvent ensuite servir à accéder à d'autres systèmes ou applications. Sa présence sur une machine Kali suggère une préparation, mais ne prouve pas son exécution.

### Question 4 : quel est le chemin absolu du fichier ultra-secret ?

![[q4-reponse.png]]

**Réponse : `/root/Desktop/SuperSecretFile.txt`**

Le chemin apparaît dans l'historique des commandes de l'utilisateur. Le fichier lui-même n'est **pas présent sur l'image** : son existence passée repose sur cet historique, et son contenu reste inconnu.

### Question 5 : quel programme a utilisé le fichier `didyouthinkwedmakeiteasy.jpg` ?

![[q5-reponse.png]]

**Réponse : `binwalk`**

D'après l'historique Bash, ce fichier a été traité avec `binwalk`, un outil open source qui recherche et extrait des données intégrées dans un fichier binaire ou un firmware.

### Question 6 : quel est le troisième objectif de la liste établie par Karen ?

![[q6-reponse.png]]

**Réponse : `Profit`**

Le troisième objectif est de tirer profit de la situation, après avoir gagné la confiance de Bob et appris à hacker.

### Question 7 : combien de fois Apache a-t-il été exécuté ?

![[Pasted image 20261213015909.png]]

**Réponse : `0`**

Les journaux d'Apache sont vides (0 octet) et `.bash_history` ne contient aucune commande de lancement du service. Les journaux vides sont l'indice principal : un service peut être démarré sans laisser de trace dans l'historique Bash (par exemple au démarrage, par `systemd`).

### Question 8 : quel fichier prouve que cette machine a servi à en attaquer une autre ?

![[q8-reponse.png]]

**Réponse : `irZLAohL.jpeg`**

L'image montre le bureau d'une machine **Windows**, alors que la machine analysée fonctionne sous Linux. Cela indique que l'utilisateur a eu accès à une autre machine.

#### Éléments de corroboration

**1. `.msf4/history` : la démarche d'attaque contre `10.0.0.101`**

```text
db_nmap -sV -O -T5 -Pn 10.0.0.101 -oX /root/nmap_out.xml
use exploit/windows/smb/ms17_010_eternalblue
set payload windows/x64/meterpreter/reverse_tcp
workspace -a Bob
use exploit/windows/http/rejetto_hfs_exec
sessions 1
use exploit/windows/local/bypassuac_fodhelper
```

Le résultat d'EternalBlue (CVE-2017-0144) est inconnu. Une session via Rejetto HFS (CVE-2014-6287) est probable, car `sessions 1` est suivi d'un module local configuré sur cette session.

**2. `framework.log` : des commandes lancées dans une session Meterpreter (21/03)**

| Heure | Message | Signification |
|---|---|---|
| 19:35:52 | Payload encodé avec `shikata_ga_nai` | Préparation du payload |
| 19:40:36 | Échec de `get_sam_hashes` | Tentative de `hashdump` |
| 19:41:57, 19:42:02, 19:42:54 | Échec de `keyscan_dump` | Tentatives de récupération des frappes |

**3. La capture elle-même.** `irZLAohL.jpeg` se trouve dans `/root/`. Après recalage de l'heure (voir la chronologie), elle est créée à 19:39:18, en pleine activité Meterpreter. Aucune commande `screenshot` n'a été retrouvée dans les traces examinées, mais son origine Meterpreter est **très probable**.

### Question 9 : de quel informaticien Karen se moquait-elle dans son script Bash ?

![[q9-reponse.png]]

**Réponse : `Young`**

Le nom apparaît dans le script `firstscript_fixed`, situé dans `/root/Documents/myfirsthack/`, qui se termine par `echo "Heck yeah! I can write bash too Young"`.

### Question 10 : à 11 h 26, quel utilisateur apparaît dans les commandes `su` répétées ?

![[q10-reponse.png]]

**Réponse : `postgres`**

Les journaux montrent que `root` a ouvert à plusieurs reprises des sessions sous le compte `postgres`, en environ une seconde. Ce rythme indique très probablement l'exécution d'un script. Une initialisation de la base de Metasploit (`msfdb init`, qui s'appuie sur PostgreSQL) est une explication plausible : `.msf4` est créé environ 2 minutes plus tôt et `.rnd` est modifié à la même seconde, après recalage de l'heure. Meterpreter, lui, s'exécute sur la machine **cible** et n'explique pas ces lignes locales.

```text
Mar 20 11:26:22 KarenHacker su[4081]: Successful su for postgres by root
                └─ machine ┘                             └ cible ┘   └ appelant
```

Dans la ligne `Successful su for X by Y`, `X` est le compte **cible** et `Y` le compte **appelant**. Ici, `postgres` est la cible et `root` l'appelant. `KarenHacker` est le **nom de la machine**, pas un compte. Il n'y a donc pas d'élévation de privilèges dans ces lignes.

### Question 11 : d'après l'historique Bash, quel est le répertoire de travail actuel ?

![[q11-reponse.png]]

**Réponse : `/root/Documents/myfirsthack/`**

---

## Synthèse des activités

L'utilisateur a préparé ses outils, reconnu une cible, l'a exploitée, puis a tenté d'en extraire des données.

```text
 PRÉPARATION          RECONNAISSANCE      EXPLOITATION            APRÈS L'ACCÈS
┌────────────────┐   ┌───────────────┐   ┌───────────────────┐   ┌──────────────────┐
│ Checklist      │   │ db_nmap vers  │   │ EternalBlue (?)   │   │ bypassuac (?)    │
│ mimikatz       │──►│ 10.0.0.101    │──►│ Rejetto HFS       │──►│ capture d'écran  │
│ Metasploit     │   │               │   │ session probable  │   │ hashdump (échec) │
└────────────────┘   └───────────────┘   └───────────────────┘   │ keyscan (échec)  │
                                                                 └──────────────────┘
(?) = résultat inconnu
```

| Constat | Preuve | Niveau de certitude |
|---|---|---|
| Objectifs liés au hacking et au profit | Checklist (Q6) | Établi pour le contenu du fichier |
| Un outil de vol d'identifiants a été téléchargé | `mimikatz_trunk.zip` (Q3) | Établi, exécution non démontrée |
| La machine `10.0.0.101` a été scannée et visée | `.msf4/history` | Établi pour les commandes saisies |
| Une session Meterpreter a été ouverte | `history` et `framework.log` | Très probable |
| Vol d'empreintes et de frappes tenté | `framework.log` | Établi pour les tentatives, échecs journalisés |
| Un poste Windows a été capturé | `irZLAohL.jpeg` (Q8) | Très probable |
| Un fichier sensible a été créé | Historique (Q4) | Probable, fichier absent de l'image |
| Des sessions `postgres` ont été ouvertes par `root` | `auth.log` (Q10) | Établi, activité non malveillante en soi |
| Apache n'a pas été utilisé | Journaux vides (Q7) | Probable |

Le lien entre la session Meterpreter et l'adresse `10.0.0.101` repose sur l'historique : `framework.log` ne nomme pas la cible.

### Chronologie

Les heures sont exprimées **en heure des journaux**. La RTC de la machine virtuelle VMware est lue en heure locale (`syslog`). Le fuseau n'a pas pu être établi avec `/root` et `/var/log`. Un décalage d'environ **10 heures** entre FTK Imager et les journaux (FTK = journaux + 10 h) est **déduit** de concordances, sans confirmation directe.

| Événement des journaux | Trace dans FTK Imager | Écart après recalage |
|---|---|---|
| `su postgres`, 20/03 11:26:22 | `.rnd` modifié à 21:26:21 | 1 s |
| Meterpreter, 21/03 19:35 à 19:42 | `irZLAohL.jpeg`, 22/03 05:39:18 | Dans la fenêtre |
| Démarrage, 22/03 05:33:06 | `.ICEauthority` lu à 15:33:34 | 28 s |

```text
20/03  11:24:28  création de .msf4                        (FTK, recalé)
       11:26:22  su : root ouvre des sessions postgres     (auth.log)
21/03  18:00:22  création de hellworld.sh                  (FTK, recalé)
       18:01:52  création de firstscript                   (FTK, recalé)
       18:04:53  création de firstscript_fixed             (FTK, recalé)
       18:11:22  création de bob.txt                       (FTK, recalé)
       18:14:58  création de l'image didyouthink...        (FTK, recalé)
       18:15:57  création de .binwalk, accès à l'image     (FTK, recalé)
       19:35:52  payload Meterpreter encodé                (framework.log)
       19:39:18  création de irZLAohL.jpeg                 (FTK, recalé)
       19:40:36  tentative de hashdump                     (framework.log)
       19:41:57  début des tentatives de keyscan           (framework.log)
       19:48:44  dernière écriture de .bash_history        (FTK, recalé)
```

La création de `.binwalk` à la seconde du dernier accès à l'image corrobore l'exécution de `binwalk` (Q5).

### Contenu du dossier `myfirsthack`

| Fichier | Contenu | Observation |
|---|---|---|
| `hellworld.sh` | `echo "hello world!"` | Premier test |
| `firstscript` | `pwd`, route par défaut, `netstat \| grep 80` | Découverte locale |
| `firstscript_fixed` | Mêmes commandes avec commentaires | Message adressé à Young |
| `didyouthinkwedmakeiteasy.jpg` | Image de 1 865 octets | Format réel à vérifier (`file`, `xxd`) |
| `bob.txt` | Vide | Aucun élément exploitable |

## Correspondance MITRE ATT&CK

Référence : ATT&CK Enterprise **v19**. Depuis cette version, la tactique *Defense Evasion* est scindée en *Stealth* et *Defense Impairment*. Les identifiants sont à vérifier sur [attack.mitre.org](https://attack.mitre.org) selon la version utilisée.

| Tactique | ID | Technique | Observation | Confiance |
|---|---|---|---|---|
| Resource Development | T1588.002 | Obtain Capabilities: Tool | Obtention de Mimikatz (Q3), usage de Metasploit (Q8) | Moyenne |
| Execution | T1059.004 | Command and Scripting Interpreter: Unix Shell | Historique et scripts Bash (Q5, Q9) | Élevée |
| Discovery | T1016 | System Network Configuration Discovery | `ip route \| grep default` dans les scripts ; exécution non démontrée par les fichiers seuls | Moyenne |
| Discovery | T1049 | System Network Connections Discovery | `netstat \| grep 80` dans les scripts ; même réserve | Moyenne |
| Discovery | T1046 | Network Service Discovery | `db_nmap` vers `10.0.0.101` | Élevée |
| Lateral Movement | T1210 | Exploitation of Remote Services | EternalBlue (résultat inconnu) et Rejetto HFS (session probable) | Élevée pour la tentative |
| Privilege Escalation | T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control | `bypassuac_fodhelper`, résultat inconnu | Élevée pour la tentative |
| Stealth | T1027.013 | Obfuscated Files or Information: Encrypted/Encoded File | Payload encodé avec `shikata_ga_nai` | Moyenne |
| Credential Access | T1003.002 | OS Credential Dumping: Security Account Manager | `hashdump` en échec | Élevée pour la tentative |
| Credential Access | T1056.001 | Input Capture: Keylogging | `keyscan_dump` en échec | Élevée pour la tentative |
| Credential Access | T1003.001 | OS Credential Dumping: LSASS Memory | Mimikatz présent, exécution **non démontrée** (Q3) | Faible |
| Collection | T1113 | Screen Capture | Capture d'un poste Windows (Q8) | Élevée |
| Stealth | T1027.003 | Obfuscated Files or Information: Steganography | Analyse d'une image avec `binwalk` (Q5), dissimulation **non démontrée** | Faible |

## Indicateurs de compromission (IOC)

Ces éléments sont propres à ce cas. Un nom de fichier se change facilement : ils sont complétés par les empreintes SHA-1. SHA-1 n'étant plus résistant aux collisions, ajouter si possible le SHA-256.

| Type | Indicateur | Contexte | Priorité | Justification | Empreinte numérique (SHA-1) |
|---|---|---|---|---|---|
| Fichier | `mimikatz_trunk.zip` | Outil de vol d'identifiants, dossier de téléchargement de `root` | Haute | Outil offensif connu ; exécution non démontrée | `1D1F458E1353C057FAC1FD2BB60E7570D80F4BD4` |
| Fichier | `irZLAohL.jpeg` | Capture d'un poste Windows | Haute | Indice d'accès à une autre machine | `7d811460117a41a92c3eba631c3daea0c08de0b0` |
| Répertoire | `/root/Documents/myfirsthack/` | Répertoire de travail | Moyenne | Son nom évoque une activité de hacking ; contenu à examiner | Sans objet |
| Chemin | `/root/Desktop/SuperSecretFile.txt` | Fichier sensible créé par l'utilisateur | Moyenne | Cité dans l'historique, contenu inconnu | N/A (fichier absent de l'image) |
| Fichier | `didyouthinkwedmakeiteasy.jpg` | Fichier traité par `binwalk` | Moyenne | Commande exécutée, mais rien n'indique que les résultats ont été exploités | `4b56366e0c3199c37a34844289b5c7afe07df0df` |
| Adresse IP | `10.0.0.101` | Cible des scans et exploits (adresse privée, RFC 1918) | Haute | Citée dans `.msf4/history` | Sans objet |
| Fichier | `/root/.msf4/history` | Commandes d'attaque | Haute | Preuve principale de la démarche | À calculer |
| Fichier | `/root/.msf4/logs/framework.log` | Erreurs de session Meterpreter | Haute | Confirme des commandes lancées en session | À calculer |
| Chemin | `/root/nmap_out.xml` | Export du scan | Moyenne | Cité dans l'historique, non observé dans `/root` | N/A |
| Compte | `postgres` | Activité `su` à 11 h 26 | Faible | Connexions réussies, ouvertes par `root` | Sans objet |

Aucune URL ni aucun nom de domaine malveillant n'est établi dans ce rapport.

## Contre-mesures défensives

| Risque | Mesure | Référence ISO/IEC 27001:2022 (Annexe A) |
|---|---|---|
| Exploitation à distance | Correctif MS17-010, SMBv1 désactivé, filtrage du port 445, mise à jour du serveur HFS | A.8.8, A.8.20 |
| Vol d'empreintes et frappes | EDR, LAPS, limitation des administrateurs locaux | A.8.2, A.8.7 |
| Connexions retour | Filtrage des flux sortants, IDS | A.8.16, A.8.20 |
| Abus de privilèges | Moindre privilège, pas de travail courant en `root`, `sudo` nominatif, MFA | A.8.2, A.8.5 |
| Outils offensifs | Liste d'applications autorisées, EDR, contrôle des téléchargements | A.8.7, A.8.19 |
| Effacement des traces | Journaux centralisés vers un SIEM, synchronisation NTP, `auditd` | A.8.15, A.8.16, A.8.17 |
| Vol d'identifiants Windows | Protection LSA, Credential Guard, segmentation réseau | A.8.5, A.8.22 |
| Fuite de données | Classification et DLP | A.5.12, A.8.12 |
| Menace interne | Revue des accès, séparation des tâches, procédure de départ | A.5.3, A.5.18, A.6.5 |

## Lab terminé

![[lab-completed.png]]

---

## Conclusion

L'analyse de l'image `FirstHack.ad1` montre que la machine de Karen, sous Kali Linux, a servi à **mener une attaque contre un autre poste**. Les traces Metasploit montrent le scan et l'exploitation de `10.0.0.101`, des tentatives de vol d'empreintes et de frappes, et une capture du bureau d'un poste Windows très probablement issue de la session.

Des limites subsistent. L'exécution de Mimikatz n'est pas démontrée, le résultat d'EternalBlue et du contournement de l'UAC est inconnu, et le contenu de `SuperSecretFile.txt` n'est pas disponible. Le décalage horaire est déduit, et le travail en `root` ne suffit pas à attribuer les actions à une personne.

**Suites recommandées :**

1. Examiner la machine `10.0.0.101` (journaux de sécurité, connexions, processus, serveur HFS).
2. Analyser les journaux réseau pour confirmer les échanges entre les deux machines.
3. Obtenir une image complète, incluant `/etc`, pour établir le fuseau horaire.
4. Préserver les preuves et documenter la chaîne de conservation (ISO/IEC 27037).

Sur le plan défensif, ce cas rappelle l'importance du **moindre privilège**, de la **journalisation centralisée** et de la **surveillance des outils offensifs**.
