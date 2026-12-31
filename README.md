# Audit M365 NIS 2

Script PowerShell qui lit les réglages de sécurité d'une organisation Microsoft 365 et écrit un rapport HTML en français. Il ne modifie rien.

![Haut du rapport : nombre de points importants, à corriger, conformes et à vérifier](captures/resume.png)

*Entreprise et données fictives.*

> Version 0.4, encore en essai. Voir [ce qui a été testé](#ce-qui-a-été-testé) avant de vous fier à un résultat.

## Contrôles

25 contrôles automatiques, et trois questions auxquelles le script ne peut pas répondre (compte de secours, sauvegarde, alertes).

| Partie | Contrôles |
| --- | --- |
| Comptes | Double authentification des utilisateurs et des administrateurs, accès conditionnel, anciennes méthodes de connexion, nombre d'administrateurs généraux, comptes réservés à l'administration, comptes et invités inactifs, accord aux applications, applications avec des droits étendus |
| Messagerie | Transferts vers l'extérieur, SPF, DKIM, DMARC, SMTP AUTH, protection contre l'hameçonnage, analyse des pièces jointes et des liens, journal d'audit |
| Partage | Partage externe SharePoint et OneDrive, expiration des liens publics, accès externe dans Teams |
| Postes | Conformité dans Intune, BitLocker, antivirus, version de Windows |

![Partie Messagerie du rapport, avec le détail, le risque et la correction](captures/messagerie.png)

## Le lien avec NIS 2

Chaque contrôle est rattaché à un objectif du ReCyF, le référentiel de l'ANSSI pour NIS 2. Cette correspondance est personnelle et indicative. Le ReCyF 2.5 est un document de travail, et un bon rapport ne prouve pas une conformité à NIS 2. Le script ne regarde que Microsoft 365. Ce projet n'est lié ni à l'ANSSI, ni à Microsoft.

## Prérequis

- Windows 10 ou 11, avec le PowerShell 5.1 déjà présent.
- L'accord de l'organisation que vous contrôlez.
- Un compte avec le rôle Lecteur général. La première fois, un administrateur général doit accepter les autorisations de lecture.
- Pour Exchange, SharePoint et Teams, trois modules de Microsoft :

```powershell
Install-Module ExchangeOnlineManagement -Scope CurrentUser
Install-Module Microsoft.Online.SharePoint.PowerShell -Scope CurrentUser
Install-Module MicrosoftTeams -Scope CurrentUser
```

Sans ces modules, les contrôles concernés sont marqués « À vérifier ».

## Utilisation

1. Téléchargez le dépôt avec **Code > Download ZIP** et décompressez-le. `Audit-M365.ps1` et `rapport.html` doivent rester dans le même dossier.
2. Double-cliquez sur `Lancer.cmd`. Windows peut afficher un avertissement, car le fichier vient d'Internet et n'est pas signé.
3. Connectez-vous dans la page qui s'ouvre. Une autre page peut apparaître pour Exchange, SharePoint et Teams, avec le même compte. Elle met parfois une minute à arriver et peut se cacher derrière le navigateur. Celle de SharePoint expire vite : le script en ouvre une seconde si besoin.

Le rapport s'ouvre à la fin. Il est enregistré dans votre dossier Documents.

| Option | Effet |
| --- | --- |
| `-Sans Teams` | Ne pas interroger un service (`Exchange`, `SharePoint`, `Teams`) |
| `-Code` | Se connecter à Graph avec un code, depuis un autre appareil |
| `-Dossier D:\Audits` | Choisir où écrire le rapport |
| `-SansRegles` | Ne pas lire les règles de boîte aux lettres, plus rapide avec beaucoup de boîtes |
| `-SansOuvrir` | Ne pas ouvrir le rapport à la fin |

## Autorisations demandées

Le script passe par l'application de Microsoft « Microsoft Graph Command Line Tools » et demande seulement des droits de lecture : `Directory.Read.All`, `Policy.Read.All`, `AuditLog.Read.All`, `SharePointTenantSettings.Read.All` et `DeviceManagementManagedDevices.Read.All`.

Il envoie des demandes de lecture à Microsoft, et le nom de vos domaines au DNS public de Google pour SPF et DMARC. Aucune donnée n'est envoyée à l'auteur.

**Le rapport contient des noms de comptes et vos points faibles. Ne le publiez pas et ne le joignez pas à un ticket GitHub.**

## Ce qui a été testé

| Essai | Résultat |
| --- | --- |
| Entra ID, Intune, Exchange, SharePoint et Teams sur une organisation d'essai Business Premium | Lecture correcte, avec un compte administrateur général |
| Double authentification | Rapport de Microsoft encore vide sur l'organisation d'essai, plus d'un jour après, à refaire |
| Les 25 contrôles avec des réponses simulées, dans une organisation mal réglée puis bien réglée | Résultats attendus |
| Compte Lecteur général qui a aussi d'autres rôles, mais ni administrateur général, ni administrateur Exchange, SharePoint ou Teams | Tous les contrôles lisibles, mêmes résultats qu'en administrateur général pour Exchange, SharePoint et Teams |
| Compte avec le seul rôle Lecteur général | Pas encore essayé |
| DKIM avec un vrai domaine personnalisé | Pas encore essayé |

## Limites

- « Conforme » veut dire que le réglage lu est bon, pas que l'organisation est protégée contre tout.
- Plusieurs contrôles demandent Entra ID P1, Defender pour Office 365 ou Intune.
- Les rôles accordés à la demande (PIM) ne sont pas comptés.
- L'état de l'antivirus est celui de Microsoft Defender.
- Les dates de fin de support de Windows sont écrites dans le script et datent de décembre 2026.

## Licence

[MIT](LICENSE). Les polices Gabarito et Instrument Sans, incluses dans `rapport.html`, sont sous [licence OFL 1.1](POLICES.txt).

Créé par [gabinhocity](https://www.gabinhocity.eu/)
