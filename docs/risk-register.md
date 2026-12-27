# Matriz de riscos 5 × 5

Classificação ilustrativa para discussão. Probabilidade (P) e impacto (I) de 1 a 5, criticidade = P × I, sendo 1–4 baixa, 5–9 moderada, 10–16 alta, 17–25 crítica. Sem medida real de ocorrência. A UI carrega o registro de core.py.

| ID | Cenário | P | I | Escore | Controle | Proprietário fictício |
|---|---|--:|--:|--:|---|---|
| R01 | Acesso indevido | 4 | 5 | 20 | RBAC + auditoria | Privacidade |
| R02 | Engenharia social | 4 | 4 | 16 | Treinamento e validação de canal | Operações |
| R03 | Exportação indevida | 3 | 5 | 15 | Projeção mínima + pseudônimos | Dados |
| R04 | Indisponibilidade | 3 | 4 | 12 | Backup e exercício restore | TI |
| R05 | Alteração do log | 2 | 5 | 10 | HMAC encadeado | Auditoria |
| R06 | Grupos pequenos | 3 | 4 | 12 | Supressão primária e complementar; total e linhas protegidos | Dados |
| R07 | Retenção excessiva | 3 | 4 | 12 | Inventário e revisão | Privacidade |

## Decisão e monitoramento

Priorizar R01 e R03 pela exposição individual. R02 pode ser mitigado com treinamento e simulação de comunicação segura, sem envio de phishing real. R04 precisa de procedimento de restauração e decisão de RTO/RPO. R05 requer âncora externa imutável em ambiente real. R06 exige avaliação contra inferência e reidentificação. R07 depende de política jurídica/institucional.

Após implementar controles, avaliar risco residual com evidências e aprovação dos responsáveis. O laboratório não reduz automaticamente os escores nem inventa medições.
