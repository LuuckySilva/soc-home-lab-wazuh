# UC-003 — Conta criada e promovida a grupo privilegiado (T1136.002 + T1098.007)

## Pedido do N1 (formato de solicitação de regra)
- **O que vi:** conta nova (`svc-backup2`) adicionada a Domain Admins segundos depois de ser criada. O SIEM gerou dois alertas separados (níveis 8 e 12), sem ligação entre eles.
- **Risco:** persistência de atacante com privilégio total no domínio.
- **Pedido:** um alerta único e crítico quando a criação e a promoção acontecem juntas.

## Especificação
| Item | Valor |
|---|---|
| Fonte | Windows Security (DC): 4720 / 4722 → 60109; 4728 / 4732 / 4756 → 60159, 60167, 60154, 60176 |
| Lógica | grupo privilegiado alterado **e** conta criada nos 5 min anteriores, **mesmo** `subjectUserName` |
| Nível | 14 |
| MITRE | T1136.002, T1098.007 |
| Regra | 100300 — `detections/windows_ad_rules.xml` |

## Antes × depois
| | Antes | Depois |
|---|---|---|
| Alertas | 60109 (8) + 60159 (12), soltos | **100300 (14)**, um incidente |
| Teste positivo | — | ✅ 10/12 07:12:29 (14 s após a criação) |
| Teste negativo | — | ✅ promoção 6 min depois: só 60176, sem 100300 |

## Falsos positivos esperados
Onboarding legítimo de administradores (conta nova já nascendo em grupo admin). **Tratamento:** conferir o chamado ou a mudança aprovada → TP benigno e fechar. Se for frequente, criar uma exceção para o processo aprovado (por exemplo, uma OU ou um autor específico).
