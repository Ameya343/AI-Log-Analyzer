# Licence

ALA is free software under the [MIT licence](../LICENSE). You may use it, also at work or in a product you sell,
change it, and pass it on. There are two conditions: keep the copyright notice and the licence text in every copy,
and accept that ALA comes without any warranty.

There is no paid edition, no licence key and no activation. Every feature is part of every copy.

## Parts made by others

These parts ship with ALA but keep their own terms. Keep their notices when you pass ALA on.

| Part | Where | Terms |
|---|---|---|
| Community detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) | `src/ala/data/sigma` | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Alerts from these rules must name the rule's author; ALA does that for you |
| MITRE ATT&CK data | `src/ala/data/attack` | [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation |

The rules in `src/ala/rules` are ALA's own and are under the MIT licence. The Python packages ALA needs, and the
language models you may connect to it, have their own licences. `ala llm recommend` shows the licence of a model.

## Contributions

What you contribute to ALA is published under the same MIT licence.

## Settings of older copies

Early copies of ALA 1.0.0 could check a licence file. The settings `license_enforcement`, `require_license`,
`license_file` and `license_keys` have no effect any more and can be deleted from `ala.yaml`, and the command
`ala license` is gone.
