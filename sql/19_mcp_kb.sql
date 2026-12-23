/* 19_mcp_kb.sql  -  Base de conhecimento editavel (business rules + manual de procedimentos)
   Geridos na SPA /admin; o MCP serve-os aos LLMs (ferramentas obter_instrucoes e manual_de_procedimentos).
     kb.documento         : texto atual (markdown) de cada documento
     kb.documento_versao  : historico completo (cada gravacao cria uma versao nova; nada se apaga)
     kb.sp_doc_save       : unica forma de gravar (controlo de concorrencia por versao + historico)
   mcp_runtime le so kb.documento; mcp_admin le tudo e grava via procedure. Idempotente. */
USE mcp;
GO
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO
IF SCHEMA_ID(N'kb') IS NULL EXEC (N'CREATE SCHEMA kb AUTHORIZATION dbo');
GO
IF OBJECT_ID(N'kb.documento', N'U') IS NULL
CREATE TABLE kb.documento (
    slug       varchar(40)   NOT NULL CONSTRAINT PK_kb_documento PRIMARY KEY,
    titulo     nvarchar(200) NOT NULL,
    conteudo   nvarchar(max) NOT NULL CONSTRAINT DF_kb_doc_conteudo DEFAULT (N''),
    versao     int           NOT NULL CONSTRAINT DF_kb_doc_versao DEFAULT (0),
    updated_by nvarchar(320) NULL,
    updated_at datetime2(3)  NOT NULL CONSTRAINT DF_kb_doc_upd DEFAULT (SYSDATETIME())
);
IF OBJECT_ID(N'kb.documento_versao', N'U') IS NULL
CREATE TABLE kb.documento_versao (
    slug     varchar(40)   NOT NULL,
    versao   int           NOT NULL,
    conteudo nvarchar(max) NOT NULL,
    nota     nvarchar(400) NULL,
    saved_by nvarchar(320) NOT NULL,
    saved_at datetime2(3)  NOT NULL CONSTRAINT DF_kb_ver_at DEFAULT (SYSDATETIME()),
    CONSTRAINT PK_kb_documento_versao PRIMARY KEY (slug, versao),
    CONSTRAINT FK_kb_ver_doc FOREIGN KEY (slug) REFERENCES kb.documento(slug)
);
GO
IF NOT EXISTS (SELECT 1 FROM kb.documento WHERE slug = 'business_rules')
    INSERT kb.documento (slug, titulo) VALUES ('business_rules', N'Business rules');
IF NOT EXISTS (SELECT 1 FROM kb.documento WHERE slug = 'manual_procedimentos')
    INSERT kb.documento (slug, titulo) VALUES ('manual_procedimentos', N'Manual de procedimentos');
GO

-- Gravar: so com a versao que o editor viu (@versao_esperada); outra pessoa pode ter gravado entretanto.
CREATE OR ALTER PROCEDURE kb.sp_doc_save
    @slug varchar(40), @conteudo nvarchar(max), @versao_esperada int, @by nvarchar(320),
    @nota nvarchar(400) = NULL, @versao int = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF NULLIF(LTRIM(RTRIM(@by)), N'') IS NULL THROW 50120, N'Falta quem grava (@by).', 1;
    IF @conteudo IS NULL THROW 50121, N'Conteudo em falta.', 1;
    IF LEN(@conteudo) > 400000 THROW 50122, N'Texto demasiado grande (max. 400 000 caracteres).', 1;
    BEGIN TRAN;
        DECLARE @atual int;
        SELECT @atual = versao FROM kb.documento WITH (UPDLOCK, HOLDLOCK) WHERE slug = @slug;
        IF @atual IS NULL BEGIN ROLLBACK; THROW 50123, N'Documento inexistente.', 1; END
        IF @atual <> @versao_esperada
        BEGIN ROLLBACK; THROW 50124, N'O documento foi alterado por outra pessoa entretanto. Recarrega a pagina (nao percas o teu texto: copia-o antes).', 1; END
        SET @versao = @atual + 1;
        INSERT kb.documento_versao (slug, versao, conteudo, nota, saved_by) VALUES (@slug, @versao, @conteudo, LEFT(NULLIF(LTRIM(RTRIM(@nota)), N''), 400), LTRIM(RTRIM(@by)));
        UPDATE kb.documento SET conteudo = @conteudo, versao = @versao, updated_by = LTRIM(RTRIM(@by)), updated_at = SYSDATETIME() WHERE slug = @slug;
    COMMIT;
END
GO

CREATE OR ALTER VIEW kb.v_documento AS
SELECT slug, titulo, versao, updated_by, updated_at, LEN(conteudo) AS tamanho
FROM kb.documento;
GO
CREATE OR ALTER VIEW kb.v_historico AS
SELECT slug, versao, nota, saved_by, saved_at, LEN(conteudo) AS tamanho
FROM kb.documento_versao;
GO

-- Permissoes -----------------------------------------------------------------------------------------------
IF DATABASE_PRINCIPAL_ID(N'mcp_runtime') IS NOT NULL
BEGIN
    GRANT SELECT ON OBJECT::kb.documento TO mcp_runtime;
    DENY  SELECT ON OBJECT::kb.documento_versao TO mcp_runtime;
    DENY  INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::kb TO mcp_runtime;
END
IF DATABASE_PRINCIPAL_ID(N'mcp_admin') IS NOT NULL
BEGIN
    GRANT SELECT ON OBJECT::kb.documento        TO mcp_admin;
    GRANT SELECT ON OBJECT::kb.documento_versao TO mcp_admin;
    GRANT SELECT ON OBJECT::kb.v_documento      TO mcp_admin;
    GRANT SELECT ON OBJECT::kb.v_historico      TO mcp_admin;
    GRANT EXECUTE ON OBJECT::kb.sp_doc_save     TO mcp_admin;
    DENY  INSERT, UPDATE, DELETE ON SCHEMA::kb  TO mcp_admin;     -- so grava pela procedure (versao + historico)
END
IF DATABASE_PRINCIPAL_ID(N'mcp_oauth') IS NOT NULL
    DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::kb TO mcp_oauth;
GO
