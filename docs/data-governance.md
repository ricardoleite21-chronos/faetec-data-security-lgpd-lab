# Governança e proteção de dados — cenário educacional

O conjunto do laboratório é sintético e não contém dados de pessoas identificáveis reais. As categorias abaixo ensinam como construir um inventário, não dão parecer sobre a base legal de qualquer instituição.

| Campo | Classe didática | Finalidade hipotética | Disponibilidade |
|---|---|---|---|
| student_id, full_name, email | Pessoal | cadastro e suporte | operador restrito; privacidade recebe contato mediante finalidade |
| course, region | Interno; pode ser pessoal se associado a pessoa | planejamento de oferta | agregados ou projeção minimizada |
| attendance | Pessoal educacional | permanência e acompanhamento | faixas na projeção, nunca frequência exata via API |
| support_flag | Informação de apoio, proxy de dado potencialmente sensível | inclusão | nenhuma API expõe o campo |
| token | Pessoal pseudonimizado | análise minimizada | analyst e privacy; não é anonimização |
| incidente/auditoria | Registro operacional fictício | investigação e prestação de contas | RBAC por papel |

## Articulação com LGPD (referência de estudo)

Consultar [Lei nº 13.709/2018, texto compilado](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm) e [ANPD](https://www.gov.br/anpd/pt-br). O curso inclui LGPD e segurança; a aplicação em software é proposta autoral.

- Art. 6º: finalidade, adequação, necessidade, transparência, segurança, prevenção e responsabilização. Aqui: inventário e projeção minimizada; transparência em README; controles e evidência verificável.
- Arts. 7º e 11: tratamento de dados pessoais e sensíveis depende da hipótese legal aplicável. Não assumir que consentimento é obrigatório ou suficiente. No cenário real, controlador identificaria hipótese adequada para cada tratamento, inclusive obrigações legais e direitos dos titulares.
- Art. 18: direitos dos titulares. Este laboratório demonstra consulta simulada por finalidade e protocolo de solicitação com estados open → reviewing → approved/rejected → closed. A aprovação é exclusivamente de simulação. Pedidos reais devem seguir procedimento validado.
- Arts. 46–49: medidas de segurança. Técnicas implementadas são exemplos, não prova de atendimento integral.
- Art. 48: incidentes com risco/dano relevante exigem avaliação de comunicação à ANPD e titulares segundo normas aplicáveis, não automaticamente todo incidente. Não há envio real a autoridades.

## Registro de operações e retenção (proposta ilustrativa)

| Operação | Responsável hipotético | Retenção proposta | Decisão |
|---|---|---|---|
| Cadastro acadêmico | Secretaria | durante vínculo + prazo aplicável a definir | bloqueio/eliminação conforme obrigação e política aprovada |
| Apoio educacional | Equipe autorizada | pelo período de necessidade justificada | revisão periódica e acesso segregado |
| Métricas | Dados | janela mínima para análise | agregação e revisão de reidentificação |
| Log de segurança | Segurança/privacidade | prazo a definir por análise de risco/obrigação | controle de acesso, revisão e eliminação segura |
| Backup | TI | calendário a definir | política de expiração e descarte controlado |

Em ambiente real, prazos não podem ser inventados; dependem de finalidade, obrigações legais, políticas institucionais e risco. O laboratório V1.1 inclui revisão dry-run sem exclusão: idade de inatividade fictícia calculada por fórmula determinística a partir do ID gerado, limiar ilustrativo entre 30 e 730 dias, contagem e revisão por privacy. O auditor pode consultar, mas não decidir. O resultado não define prazo legal.

## Fluxo de atendimento a titular (procedimental)

1. Receber pedido por canal institucional e registrar protocolo, sem exposição.
2. Confirmar identidade de forma proporcional e verificar representação legal quando aplicável.
3. Identificar categoria do pedido, tratamento envolvido, responsáveis e eventuais impedimentos legais.
4. Consultar a base exclusivamente por perfil autorizado e finalidade apropriada, preservando outros titulares.
5. Encaminhar pedido de acesso/correção/eliminação ou outro direito ao controlador e encarregado, com prazo aplicável e justificativas.
6. Responder ao titular pelo canal aprovado e registrar evidência mínima, sem dados pessoais no log técnico.
7. Revisar retenção e medidas de prevenção.

O endpoint de contato da role privacy com finalidade `access_request` ilustra o passo 4; não implementa um canal legal de solicitação nem alterações reais.

## Indicadores didáticos

Matrículas sintéticas, grupos suprimidos (<5), supressão complementar, negações, incidentes não encerrados e riscos catalogados. A V1.2 oculta um segundo grupo elegível quando apenas um grupo é pequeno; oculta também o total geral quando há qualquer supressão. A projeção exclui as linhas dos mesmos grupos. Não há garantia contra inferência por cruzamento com fontes auxiliares, snapshots anteriores ou acesso privilegiado; um projeto real exige avaliação estatística e controles complementares. Não interpretar contagens do laboratório como resultados de instituição real.

A V1.1 permite registrar, revisar e encerrar os protocolos simulados por tipo, de modo que os IDs fictícios são projetados como tokens no registro consultável. O fluxo não realiza alteração, entrega ou exclusão real.
