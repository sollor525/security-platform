-- 旧人员保留本地登录。企业身份按签发方和稳定主体号登记，停用或退役后仍保留原绑定。
ALTER TABLE security_platform.principals
    ADD COLUMN auth_method text NOT NULL DEFAULT '',
    ADD COLUMN issuer text NOT NULL DEFAULT '',
    ADD COLUMN external_subject text NOT NULL DEFAULT '',
    DROP CONSTRAINT principals_check,
    ADD CONSTRAINT principal_login CHECK (
        (kind = 'user' AND role <> '' AND certificate_sha256 IS NULL AND source_revision IS NULL
            AND ((auth_method = '' AND issuer = '' AND external_subject = ''
                    AND (state <> 'active' OR password_hash IS NOT NULL))
                OR (auth_method IN ('oidc','ldaps') AND issuer <> '' AND external_subject <> ''
                    AND password_hash IS NULL)))
        OR (kind <> 'user' AND role = '' AND permissions = '{}' AND password_hash IS NULL
            AND auth_method = '' AND issuer = '' AND external_subject = ''
            AND source_revision IS NOT NULL AND (state <> 'active' OR certificate_sha256 IS NOT NULL)));

-- 同一企业内的外部身份只能对应一个主体，显示名和电子邮箱均不参与查找。
CREATE UNIQUE INDEX principal_enterprise_subject
    ON security_platform.principals(enterprise_id, issuer, external_subject)
    WHERE auth_method <> '';

-- 不存外部令牌和目录口令。外部会话只在启用相同认证配置的入口有效，旧会话保持本地单因素。
ALTER TABLE security_platform.sessions
    ADD COLUMN provider_binding text NOT NULL DEFAULT '',
    ADD COLUMN mfa boolean NOT NULL DEFAULT false,
    ADD CHECK ((provider_binding='' AND NOT mfa) OR provider_binding ~ '^[0-9a-f]{64}$');
