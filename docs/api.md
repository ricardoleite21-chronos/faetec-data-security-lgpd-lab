# API local

Autenticação HTTP Basic com as credenciais geradas em init; recomenda-se navegador local para GETs. Use somente a base sintética. Não alojar publicamente. Exemplo abaixo usa solicitação interativa de senha pelo curl.exe/terminal, evitando credenciais em comandos ou arquivos.

| Método | Endpoint | Perfil | Resultado |
|---|---|---|---|
| GET | /health | público | saúde do processo, sem registros |
| GET | / | autenticado | dashboard com recursos por papel |
| GET | /api/metrics | todos | KPIs e riscos; total nulo quando há supressão |
| GET | /api/catalog | todos | catálogo sem dados individuais; consulta auditada |
| GET | /api/students | analyst, privacy | tokens, curso/região, faixa de frequência (apenas grupos divulgáveis) |
| GET | /api/contact/{student_id}?reason=support | operator, privacy | contato fictício; operador mascarado |
| GET | /api/contact/{student_id}?reason=access_request | privacy | contato fictício completo |
| GET | /api/incidents | operator, privacy, auditor | registro |
| POST | /api/incidents | operator, privacy | JSON category/severity |
| POST | /api/incidents/{id}/transition | operator, privacy | JSON state |
| GET | /api/audit | auditor, privacy | até 100 eventos e verificação da cadeia inteira |
| GET | /api/rights | operator, privacy, auditor | protocolos com pseudônimos |
| POST | /api/rights | operator, privacy | JSON subject_id fictício/kind |
| POST | /api/rights/{id}/transition | privacy | JSON state; revisão simulada |
| GET | /api/retention | privacy, auditor | revisões de retenção |
| POST | /api/retention | privacy | JSON cutoff (30–730 dias); dry-run |
| POST | /api/retention/{id}/transition | privacy | JSON state; decisão sem exclusão |

```powershell
curl.exe -u analyst http://127.0.0.1:8000/api/metrics
curl.exe -u analyst http://127.0.0.1:8000/api/students
curl.exe -u analyst "http://127.0.0.1:8000/api/contact/FICT-00001?reason=support"
```

O terceiro comando retorna 403. Para testar incidente via CLI: `python -m privacy_lab scenario` (exercício fictício, operações diretas sob controle local). A API permite POST JSON autenticado via curl/HTTP client, por exemplo payload `{"category":"phishing","severity":"high"}` com Content-Type application/json. Categorias: phishing, access_violation, exposure, availability, misconfiguration. Severidades: low, medium, high, critical. Transições: open→triaged→contained→resolved→closed. Não enviar descrição livre ou dados privados.

Resultados: 200 sucesso; 201 criação; 401 credencial inválida/ausente; 403 perfil/finalidade negada; 404 inexistente; 409 transição inválida; 415 tipo incorreto; 422 esquema inválido. O JSON não inclui chaves, senhas ou valores de identificação na auditoria.

### Interface operacional V1.2

O dashboard autenticado oferece formulários nativos para abrir/avançar incidentes e solicitações de titular, e simular retenção; perfis sem escrita não recebem formulários. A API aplica o RBAC mesmo se alguém tentar enviar uma solicitação diretamente. Formulários aceitam apenas campos enumerados, usam POST, token CSRF HMAC vinculado à identidade com 20 minutos de validade e validação de origem quando enviada. Após o POST, redirecionam para o dashboard atualizado. Requisições inválidas são rejeitadas e registradas sem eco de payload. Não há alteração de registros pessoais. Solicitação: access, rectification, erasure, information. Retenção: pending_review → approved_dry_run/held → closed.

Na V1.2, cabeçalhos Basic malformados, ausentes ou inválidos são rejeitados com 401 e auditados sem registrar valores do cabeçalho. O catálogo gera evento de acesso para cada leitura pela API e dashboard. Grupos pequenos e complementares são omitidos da projeção e das métricas; synthetic_students retorna null quando há supressão.
