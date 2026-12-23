/* 20_mcp_nivel_equipa.sql  (migracao; idempotente)
   - novo nivel 'equipa' (valor = raw.equipa.idEquipa): ve as pessoas dessa equipa (rel_utilizador_equipa).
     E dinamico: quando a carga de dados muda a equipa, o ambito acompanha-a (nao ha um grant por membro).
   Depois de correr este script, voltar a correr 14_mcp_acl.sql e 16_mcp_access_admin.sql (CREATE OR ALTER). */
USE mcp;
GO
SET XACT_ABORT ON;
BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_grant_nivel' AND parent_object_id = OBJECT_ID(N'acl.grant_manual'))
        ALTER TABLE acl.grant_manual DROP CONSTRAINT CK_grant_nivel;
    IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_grant_valor' AND parent_object_id = OBJECT_ID(N'acl.grant_manual'))
        ALTER TABLE acl.grant_manual DROP CONSTRAINT CK_grant_valor;
    ALTER TABLE acl.grant_manual WITH CHECK ADD CONSTRAINT CK_grant_nivel CHECK (nivel IN ('consultor','equipa','hub','bg','master'));
    ALTER TABLE acl.grant_manual WITH CHECK ADD CONSTRAINT CK_grant_valor
        CHECK ((nivel = 'master' AND valor IS NULL) OR (nivel IN ('consultor','equipa','hub','bg') AND valor IS NOT NULL));
COMMIT;
GO
