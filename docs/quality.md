# Qualidade, reprodução e limites V1.2

A auditoria da V1.1 encontrou dois problemas reproduzidos: HTTP 401 de cabeçalho malformado sem evento, catálogo consultado sem evento; e inferência de um grupo pequeno por diferença de totais. A V1.2 registra as rejeições de autenticação sob ator anônimo com categoria fixa, sem dados brutos, registra o catálogo e sincroniza a política de divulgação entre projeção e agregação.

| Verificação | Resultado comprovado |
|---|---|
| 24 registros de teste | 1 grupo primário, 1 complementar, 15 linhas divulgáveis; total exato nulo |
| 4 registros | todos os grupos suprimidos; nenhuma linha disponível e total protegido |
| 240 registros padrão | cinco grupos divulgáveis; 240 linhas pseudonimizadas |
| SQL/API | mesmos grupos divulgáveis no cenário de 24 registros |
| Autenticação | 401 para cabeçalho inválido; evento HMAC sem valor da credencial |
| Catálogo | eventos para os quatro papéis e acesso via dashboard |
| Regressão | 66 testes aprovados incluindo PostgreSQL |
| Cobertura | 92% combinando linhas e branches, não equivale a completude ou segurança absoluta |

A consulta de métricas utiliza o mesmo particionamento fixo da projeção. Não é um mecanismo de privacidade diferencial; usuários com acesso administrativo ou registros históricos podem inferir outras informações. O laboratório não impede ataques de negação de serviço nem garante anonimato.

## Reprodutibilidade

O núcleo possui constraints de versões observadas em Python 3.12. As dependências exclusivas do Windows estão previstas no lock, mas não instaladas aqui. As integrações opcionais fixam versões diretas; o relatório do Streamlit lista o ambiente Linux usado. Não são locks universais com hashes. O pipeline contém teste local, limiar de cobertura, pip-audit, teste PostgreSQL e opção Streamlit; o Windows executará o launcher em modo --check. Não confundir configuração com execução remota.

pip-audit consultou 16 dependências do núcleo aplicáveis ao Linux em 27/12/2026 e não informou vulnerabilidades conhecidas. Esse resultado não cobre sistemas operacionais, contêineres, dependências opcionais, plataforma ou falhas ainda desconhecidas. A consulta precisa ser repetida no GitHub/ambiente real.

PostgreSQL 16.2 foi executado com binários locais de pgserver, em base descartável e conexão loopback protegida por senha temporária. Isso não valida o Docker Compose; Docker não estava disponível. Streamlit 1.69.0 foi testado via AppTest com um servidor FastAPI localhost, sem navegador real. A UI principal foi testada por HTTP real. O iniciador .cmd está preparado mas não foi executado no Linux. O certificado protegido é idêntico ao da V1.1; sua autenticação institucional não foi verificada.
