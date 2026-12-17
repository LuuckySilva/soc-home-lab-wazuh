# SOC Home Lab com Wazuh

![gitleaks](https://github.com/LuuckySilva/soc-home-lab-wazuh/actions/workflows/gitleaks.yml/badge.svg)

Laboratório de Blue Team / SOC N1: SIEM Wazuh em Docker, endpoints Linux e Windows (Sysmon + Active Directory), API Node/Express monitorada, ataques simulados (Atomic Red Team) mapeados no MITRE ATT&CK, relatórios de incidente e automação de triagem (mini-SOAR).

## Estrutura
| Pasta | Conteúdo |
|---|---|
| `lab/` | Arquivos de infraestrutura (Docker Compose, configs) |
| `detections/` | Regras e decoders customizados do Wazuh |
| `reports/` | Relatórios de incidente no formato N1 |
| `automation/` | Scripts do mini-SOAR (enriquecimento + alertas) |
| `docs/` | Arquitetura, playbooks e anotações |

## Status
- [x] Fase 0: ambiente (WSL2 + Docker) e estrutura do repositório
- [x] Fase 1: Wazuh + agente Linux
- [x] Fase 2: API Node instrumentada — força bruta (T1110.001) e IDOR (OWASP A01): explorar → detectar → corrigir → validar
- [x] Fase 3: Windows Server 2022 + AD (lab.local) + Sysmon + PowerShell 4104 + agente Wazuh
- [x] Fase 4: ransomware simulado (T1490 → T1486)

## Detecções implementadas
| Regra | Descrição | MITRE | Nível | Relatório |
|---|---|---|---|---|
| 100101 | Falha de login isolada na lab-api | — | 5 | — |
| 100102 | Login bem-sucedido na lab-api | — | 3 | — |
| 100103 | Token JWT inválido | — | 5 | — |
| 100110 | Força bruta: 5+ falhas do mesmo IP em 60 s | T1110.001 | 10 | [001](reports/001-forca-bruta-api.md) |
| 100104 | Pedido inexistente (404) | — | 3 | — |
| 100120 | IDOR concedido / regressão da correção | OWASP A01 · CWE-639 | 12 | [002](reports/002-idor-api.md) |
| 100121 | Enumeração de IDs (inexistentes ou negados) | OWASP A01 | 8 | [002](reports/002-idor-api.md) |
| 100122 | Tentativa de IDOR bloqueada | OWASP A01 | 8 | [002](reports/002-idor-api.md) |
| 100200–100203 | Precursores de ransomware: vssadmin, wmic, wbadmin, bcdedit | T1490 | 12 / 10 | [003](reports/003-ransomware-dc01.md) |
| 100210 / 100211 | Arquivo com extensão de ransomware / nota de resgate (FIM) | T1486 | 10 | [003](reports/003-ransomware-dc01.md) |
| 100212 | Ransomware em andamento: 10+ arquivos criptografados em 60 s | T1486 | 14 | [003](reports/003-ransomware-dc01.md) |
| 100300 | Conta criada + grupo privilegiado alterado pelo mesmo autor em 5 min | T1136.002 / T1098.007 | 14 | [004](reports/004-persistencia-ad.md) |

## Documentação
- [Rotina de turno N1](docs/rotina-n1.md) · [Modelo de relatório](reports/TEMPLATE.md) · [Troubleshooting](docs/troubleshooting.md) · [Casos de uso](docs/use-cases/)
