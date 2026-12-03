# Relatório 003 — Ransomware simulado no DC01: inibição de recuperação (T1490) + criptografia (T1486)

| Campo | Valor |
|---|---|
| Período | 2026-12-01 20:21 → 2026-12-02 19:50 BRT (UTC−3) |
| Ativo | DC01 (Windows Server 2022, controlador de domínio lab.local, agente 005) |
| Alertas | 100200 / 100201 (T1490, nível 12) · 100210 (nível 10) · 100211 (nível 10) · **100212 (nível 14)** |
| MITRE ATT&CK | **T1490** Inhibit System Recovery · **T1486** Data Encrypted for Impact (tática Impact) |
| Severidade | **Crítica** — ransomware em controlador de domínio |
| Classificação | **TP malicioso** (simulação autorizada: Atomic Red Team + script controlado, VM isolada) |
| Escalado para N2? | **Sim, imediatamente (P1)** |

## Resumo
Um ataque em duas etapas, típico de ransomware: primeiro as **cópias de sombra foram apagadas** (impedindo a restauração), depois **30 documentos foram "criptografados"** (extensão `.locked`) e uma **nota de resgate** foi deixada. A detecção padrão do SIEM tratou as duas etapas como eventos genéricos de baixa severidade. Com regras próprias, as duas passaram a gerar alertas críticos em segundos: o nível 14 saiu 1,6 s após o 1º arquivo criptografado.

## Linha do tempo (BRT)
| Data/hora | Evento | Detecção |
|---|---|---|
| 01/12 ~07:00 | Exclusão no Defender para `C:\AtomicRedTeam` (preparação do teste) | **Nenhuma no SIEM** — manager desligado + canal do Defender não coletado (lacuna de visibilidade) |
| 01/12 20:22:53 | `cmd.exe /c vssadmin.exe delete shadows /all /quiet` (LAB\Administrator) | Só a regra genérica **92032**, nível 3, MITRE T1087/T1059.003 — **FN operacional** (fora da fila ≥ 7) |
| 01/12 21:04:45 | Repetição após a regra nova (vssadmin) | **100200**, nível 12, **T1490** |
| 01/12 21:06:02 | Variação via `wmic shadowcopy delete` | **100201**, nível 12, **T1490** |
| 02/12 07:24:36 | 1ª simulação de criptografia (30 arquivos + nota) | 61 alertas genéricos **553** (nível 7) / **554** (nível 5), sem contexto de ransomware — **FN operacional** |
| 02/12 19:50:17.476 | 2ª simulação, com as regras de FIM corrigidas (1º arquivo: `contrato1.txt.locked`) | **100210**, nível 10 — 27 alertas até 19:50:20.377 |
| 02/12 19:50:19.117 | 10º arquivo criptografado (`contrato18`) | **100212**, nível **14** — 1º disparo, **1,6 s após o 1º arquivo**; repete em 19:50:19.796 (20º) e 19:50:20.422 (30º) |
| 02/12 19:50:20.467 | Nota de resgate `c:\labdata\leia-me.txt` | **100211**, nível 10 |

## Evidências
- Sysmon EID 1: `Image: C:\Windows\System32\vssadmin.exe`, `CommandLine: vssadmin.exe delete shadows /all /quiet`, `ParentImage: C:\Windows\System32\cmd.exe`, `User: LAB\Administrator`.
- `vssadmin list shadows` antes: 1 cópia → depois: "No items found".
- FIM (syscheck): 30 arquivos `.locked` criados + 30 originais apagados em ~3 s (19:50:17.476 → 19:50:20.377), mais a nota `leia-me.txt`.
- Contagem no dashboard: **31 alertas = 27 × 100210 + 3 × 100212 + 1 × 100211**. O evento que completa cada grupo de 10 sai como 100212, e não como 100210 (ex.: `contrato18`, `contrato27`): no Wazuh, cada evento gera um único alerta.

## Análise
- **Padrão de ransomware:** a inibição de recuperação (T1490) **antecede** a criptografia (T1486). Detectar o T1490 é detectar o ataque **antes do dano**.
- **Por que as regras padrão não bastavam:** o evento existia, mas a classificação genérica (nível 3 / 5 / 7) escondia o incidente no ruído. Um N1 olhando a fila de alertas altos não veria o ataque.
- **Lacunas de visibilidade encontradas:** (1) o canal `Windows Defender/Operational` não é coletado; (2) com o manager desligado, os eventos daquele período não chegaram ao SIEM.

## Decisão
**Escalar imediatamente (P1).** Ransomware ativo em um controlador de domínio compromete o ambiente inteiro (autenticação, GPOs, contas privilegiadas).

## Escalonamento
- **Para:** N2 / Resposta a Incidentes (e gestão, por se tratar de P1)
- **Ação recomendada:** isolar o DC01 da rede **sem desligar** (preservar a memória); desabilitar a conta `LAB\Administrator` usada no ataque e trocar as credenciais privilegiadas; procurar os mesmos indicadores em outros hosts; verificar a integridade de backups **offline**; preservar as evidências (logs, imagem de disco e de memória).
- **Evidências anexadas:** alertas 100200, 100201, 100210, 100211, 100212; eventos Sysmon EID 1; log do FIM.

## Detecção e lições
- **Regras:** `detections/windows_ransomware_rules.xml` — 100200–100203 (T1490) e 100210–100212 (T1486). Caso de uso: [UC-002](../docs/use-cases/UC-002-t1490-ransomware.md).
- **Antes → depois:** 92032 nível 3 → **100200 nível 12** · 61 alertas de nível 5/7 → **100212 nível 14** 1,6 s após o 1º arquivo.
- **Lições:** o nível do alerta decide se o ataque é visto; nem todo campo do dashboard tem o mesmo nome dentro da regra (TS-005); lacuna de coleta é um achado a reportar, não um "nada aconteceu".
- **Próximas melhorias:** coletar o canal do Defender; correlacionar T1490 seguido de T1486 no mesmo host como um único incidente.
