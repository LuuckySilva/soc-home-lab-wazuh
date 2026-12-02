# UC-002 — Precursores de ransomware: inibição de recuperação do sistema (T1490)

## Pedido (formato N1 → Engenharia de Detecção)
**Lacuna identificada:** em 2026-12-01 20:22 BRT, o comando `vssadmin.exe delete shadows /all /quiet` foi executado no DC01 (Sysmon EID 1). O SIEM classificou o evento na regra genérica **92032** ("Suspicious Windows cmd shell execution"), com **nível 3** e MITRE **T1087/T1059.003**.
**Impacto:** com nível 3, o evento fica **fora da fila de triagem** (nível ≥ 7). Apagar as cópias de sombra é o passo que ransomwares executam **antes de criptografar**. Detectar nesse ponto permite conter o ataque antes do dano.
**Solicitação:** criar uma detecção específica para inibição de recuperação, com severidade alta e mapeamento **T1490**.

## Especificação
| Campo | Definição |
|---|---|
| Fonte de dados | Sysmon Event ID 1 (criação de processo) — canal `Microsoft-Windows-Sysmon/Operational` |
| Lógica | `originalFileName` (resiste a renomear o executável) **e** linha de comando, sem diferenciar maiúsculas: `vssadmin delete shadows / resize shadowstorage` · `wmic shadowcopy delete` · `wbadmin delete catalog/systemstatebackup/backup` · `bcdedit recoveryenabled no / bootstatuspolicy ignoreallfailures` |
| Regras | `detections/windows_ransomware_rules.xml` — 100200 a 100203 (filhas de 61603 e 92032) |
| MITRE ATT&CK | **T1490** — Inhibit System Recovery (tática Impact) |
| Severidade | 12 (vssadmin, wmic, wbadmin) · 10 (bcdedit) — precursor direto de ransomware |
| Falsos positivos esperados | Rotina de backup ou manutenção que recria as cópias de sombra (validar com a equipe de infraestrutura; se legítima, criar exceção por host/conta, nunca desligar a regra) |
| Como testar | Atomic Red Team `T1490-1` (vssadmin) e `T1490-2` (WMIC), depois de criar uma cópia de sombra com `vssadmin create shadow /for=C:` |
| Resposta | Tratar como **possível ransomware em andamento**: escalar imediatamente; recomendar isolar o host e verificar outros hosts com a mesma atividade |

## Antes e depois
| | Antes | Depois |
|---|---|---|
| Regra | 92032 (genérica) | **100200** (específica) |
| Nível | 3 — fora da fila | **12** — topo da fila, notificação |
| MITRE | T1087 / T1059.003 (incorreto para o contexto) | **T1490** |
| Descrição | "Suspicious Windows cmd shell execution" | "Precursor de ransomware: cópias de sombra apagadas/reduzidas via vssadmin por LAB\Administrator" |
