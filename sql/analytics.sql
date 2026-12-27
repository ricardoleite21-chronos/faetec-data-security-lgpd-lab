-- Consultas de estudo sobre a base SINTÉTICA; execute somente como
-- operador administrativo local do laboratório. Não são o controle de autorização.
-- Supressão primária e complementar, consistente com a API.
-- Nenhum total geral é divulgado quando há supressão; não cruzar com acesso bruto.
WITH groups AS (
  SELECT course, COUNT(*) AS student_count FROM students GROUP BY course
), eligible AS (
  SELECT course, student_count, ROW_NUMBER() OVER (ORDER BY student_count, course) AS eligible_rank
  FROM groups WHERE student_count >= 5
), primary_count AS (
  SELECT COUNT(*) AS n FROM groups WHERE student_count < 5
)
SELECT course, student_count
FROM eligible CROSS JOIN primary_count
WHERE NOT (primary_count.n = 1 AND eligible.eligible_rank = 1)
ORDER BY course;

SELECT status, COUNT(*) AS incident_count
FROM incidents GROUP BY status ORDER BY status;

SELECT action, decision, COUNT(*) AS events
FROM audit GROUP BY action, decision ORDER BY action, decision;

-- Não exportar os registros brutos para usuários de analytics.
-- A projeção com pseudônimos HMAC e o RBAC são feitos pelo backend Python.

-- V1.1: solicitações e revisões simuladas (sem IDs de titulares).
SELECT kind, status, COUNT(*) AS requests
FROM rights_requests GROUP BY kind,status ORDER BY kind,status;
SELECT status,COUNT(*) AS reviews,SUM(candidate_count) AS simulated_candidates
FROM retention_reviews GROUP BY status ORDER BY status;
