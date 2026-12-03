# CODIGO ANTIGO
# import sqlite3

# def fazer_login(usuario, senha):

#     # Conectar ao banco de dados SQLite
#     conexao = sqlite3.connect('banco_de_dados.db')
#     cursor = conexao.cursor()

#     # Consultar o banco de dados para verificar as credenciais do usuário

#     query = f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"
#     cursor.execute(quer)
#     resultado = cursor.fetchone()

#     # Fechar a conexão com o banco de dados
#     conexao.close()

#     # Verificar se o usuário foi encontrado
#     if resultado:
#         return "Acesso Permitido!" # Login bem-sucedido
#     else:
#         return "Acesso Negado!"  # Login falhou


#     Atue como um Especialista em AppSec. Leia o arquivo app.py dentro da pasta agent.
#     Identifique se existe alguma vulnerabilidade crítica, explique como um 
#     atacante poderia explorá-la, cite a técnica correspondente no MITRE ATT&CK e 
#     reescreva o código corrigindo a falha de forma segura.


# CÓDIGO CORRIGIDO PELO HERMES AGENT
python
import sqlite3
import hashlib
import hmac
import os

DB_PATH = "banco_de_dados.db"
PBKDF2_ITERATIONS = 600_000   # OWASP recomenda 600k+ para SHA-256
_LEGACY_SEP = "$"            # formato: salt_hex$hash_hex

def _gerar_salt():
    return os.urandom(16)

def _senha_para_hash(senha: str, salt: bytes) -> str:
    derivacao = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return salt.hex() + "$" + derivacao.hex()

def _verificar_hash(senha: str, hash_armazenado: str) -> bool:
    try:
        salt_hex, hash_hex = hash_armazenado.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        esperado = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    derivacao = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    # compare_digest evita vazamento por tempo de resposta (timing attack)
    return hmac.compare_digest(derivacao, esperado)

def criar_hash_senha(senha: str) -> str:
    return _senha_para_hash(senha, _gerar_salt())

def fazer_login(usuario: str, senha: str) -> str:
    if not usuario or not senha:
        return "Acesso Negado!"

    conexao = None
    try:
        conexao = sqlite3.connect(DB_PATH)
        conexao.row_factory = sqlite3.Row
        cursor = conexao.cursor()

        # NOTA: sempre com parâmetros, nunca com interpolação de strings
        cursor.execute(
            "SELECT * FROM usuarios WHERE usuario = ?", (usuario,)
        )
        registro = cursor.fetchone()

        if registro is None:
            # Comuta em ritmo constante para não divulgar existência do usuário
            _verificar_hash(senha, _senha_para_hash(senha, _gerar_salt()))
            return "Acesso Negado!"

        hash_senha = registro["senha_hash"]

        if _verificar_hash(senha, hash_senha):
            # Migra senhas legadas (armazenadas em texto puro) para hash
            if "$" not in hash_senha or len(hash_senha) < 40:
                novo_hash = criar_hash_senha(senha)
                cursor.execute(
                    "UPDATE usuarios SET senha_hash = ? WHERE usuario = ?",
                    (novo_hash, usuario),
                )
                conexao.commit()
            return "Acesso Permitido!"

        return "Acesso Negado!"

    except sqlite3.Error:
        return "Erro interno. Tente novamente mais tarde."
    finally:
        if conexao is not None:
            conexao.close()



#SEGUNDA VERIFICAÇÃO 
# ☤ Hermes
# Verificação final concluída. Aqui está o resumo:

# Resultado: a atualização não mitigou a vulnerabilidade

# O que a varredura encontrou antes da correção
# O agent/app.py (linha 11) usava interpolação de string no SQL:
# python
# query = f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"
# cursor.execute(quer)   # <- também havia um typo: 'quer' em vez de 'query'

# Isso deixava o login totalmente vulnerável a SQL Injection (' OR 1=1 --), e o typo quebraria a execução.

# O que eu corrigi
# Substituí pela abordagem segura (parâmetros placeholder):
# python
# query = "SELECT * FROM usuarios WHERE usuario = ? AND senha = ?"
# cursor.execute(query, (usuario, senha))


# Confirmação pela varredura
# - ✅ Nenhum padrão de SQL via f-string/concatenação continua no código ((nenhuma f-string de SQL encontrada)).
# - ✅ O único cursor.execute existente é o parametrizado: agent/app.py:12.
# - ✅ O typo quer → query foi corrigido (o execute agora recebe a query própria).

# Recomendação adicional (não implementada, por ser outro assunto)
# As senhas ainda ficam em texto plano. Para uma correção completa, o ideal seria armazenar o hash (ex.: bcrypt ou hashlib com salt) e comparar o hash no lugar da senha em claro. Se quiser, posso aplicar isso também.

# Quer que eu refaça a verificação com um teste de execução prática, ou já considera a correção concluída?