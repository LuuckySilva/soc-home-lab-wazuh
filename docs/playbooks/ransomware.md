# Playbook N1 — Suspeita de ransomware

**Gatilhos:** 100200–100203 (T1490, inibição de recuperação) · 100210 / 100211 / 100212 (T1486, criptografia)
**Prioridade:** P1 — tempo é o fator crítico. Cada minuto = mais arquivos criptografados.

## Primeiros 15 minutos (N1)
1. **Confirmar (2 min):** abrir o alerta e checar `agent.name`, o usuário, o processo pai (`ParentImage`) e o horário. Há 100212 (em massa) ou só um evento isolado?
2. **Medir o escopo (3 min):** `rule.groups:ransomware` nas últimas 24 h, em **todos os agentes**. Outros hosts afetados? A mesma conta em vários hosts?
3. **Escalar (imediato):** abrir um incidente P1 e acionar o N2/IR por telefone, além do chamado. Não esperar terminar a análise.
4. **Recomendar a contenção** (quem executa é o N2/IR, conforme a política):
   - isolar o host da rede — **não desligar** (a memória pode conter a chave de criptografia e evidências);
   - desabilitar a conta envolvida;
   - suspender os compartilhamentos de rede acessíveis pelo host.
5. **Preservar e registrar:** linha do tempo com horários (em um único fuso), IOCs (nomes de arquivo, extensão, nota, hashes, comandos) e prints dos alertas.

## Não fazer
- ❌ Desligar o host antes da orientação do IR.
- ❌ Apagar ou abrir a nota de resgate e os arquivos criptografados.
- ❌ Contatar o atacante ou falar em pagamento — é decisão da gestão, do jurídico e do IR.
- ❌ Restaurar backup antes de confirmar que o atacante saiu do ambiente.

## Critério de fechamento (pelo IR)
Causa raiz identificada, acesso do atacante removido, sistemas restaurados de backup íntegro, detecções revisadas.
