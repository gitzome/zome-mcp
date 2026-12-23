/* 17_mcp_nivel_consultor.sql  (migracao; idempotente)
   - nivel 'pessoa' passa a 'consultor'
   - nivel 'rede' deixa de existir (era igual a 'master'): grants 'rede' existentes passam a 'master'
   Depois de correr este script, voltar a correr 14_mcp_acl.sql e 16_mcp_access_admin.sql (CREATE OR ALTER). */
USE mcp;
GO
SET XACT_ABORT ON;
BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_grant_nivel' AND parent_object_id = OBJECT_ID(N'acl.grant_manual'))
        ALTER TABLE acl.grant_manual DROP CONSTRAINT CK_grant_nivel;
    IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = N'CK_grant_valor' AND parent_object_id = OBJECT_ID(N'acl.grant_manual'))
        ALTER TABLE acl.grant_manual DROP CONSTRAINT CK_grant_valor;

    UPDATE acl.grant_manual SET nivel = 'consultor' WHERE nivel = 'pessoa';
    UPDATE acl.grant_manual SET nivel = 'master', valor = NULL WHERE nivel = 'rede';
    IF OBJECT_ID(N'audit.acl_change', N'U') IS NOT NULL
    BEGIN
        EXEC (N'UPDATE audit.acl_change SET nivel = ''consultor'' WHERE nivel = ''pessoa'';
                UPDATE audit.acl_change SET nivel = ''master'' WHERE nivel = ''rede'';');
    END

    ALTER TABLE acl.grant_manual WITH CHECK ADD CONSTRAINT CK_grant_nivel CHECK (nivel IN ('consultor','hub','bg','master'));
    ALTER TABLE acl.grant_manual WITH CHECK ADD CONSTRAINT CK_grant_valor
        CHECK ((nivel = 'master' AND valor IS NULL) OR (nivel IN ('consultor','hub','bg') AND valor IS NOT NULL));
COMMIT;
GO
