# Sistema de Autenticação Reutilizável

Um sistema de autenticação backend construído com FastAPI. 
Projetado para ser facilmente integrado como o núcleo de autenticação de qualquer projeto moderno que necessite de gerenciamento de usuários.

---

## Funcionalidades Principais

- **Registro de Usuário:** Fluxo de criação de conta com validação de complexidade de senha.
- **Autenticação baseada em JWT:** Usa JSON Web Tokens (JWT) com tokens de acesso (curta duração) e tokens de atualização (longa duração) para máxima segurança e usabilidade.
- **Confirmação de E-mail:** Novos usuários recebem um link para confirmar seu endereço de e-mail antes de poderem fazer login.
- **Recuperação de Senha:** Fluxo seguro para que usuários possam redefinir suas senhas via e-mail.
- **Hashing Seguro de Senhas:** As senhas são armazenadas de forma segura usando o algoritmo `bcrypt`.
- **Proteção contra Força Bruta:** Os endpoints mais sensíveis (login, registro, etc.) possuem limitação de requisições (rate limiting) por IP.
- **Operações Assíncronas:** Todo o sistema, incluindo as interações com o banco de dados (via SQLAlchemy), é assíncrono, garantindo alta performance.
- **Logging Estruturado:** Registra os eventos importantes da aplicação em console e arquivo, facilitando a depuração e auditoria.

---

## Tecnologias Utilizadas

- **Backend:** FastAPI
- **Banco de Dados:** SQLAlchemy (com suporte assíncrono)
- **Validação de Dados:** Pydantic
- **Segurança:** Passlib (para hashing), python-jose (para JWT)
- **Gerenciamento de Dependências:** PDM
- **Envio de E-mail:** fastapi-mail

---

## Instalação e Execução

Siga os passos abaixo para configurar e executar o projeto localmente.

**1. Clone o Repositório**
```bash
git clone <URL_DO_REPOSITORIO>
cd auth-system
```

**2. Instale as Dependências**

O projeto utiliza [PDM](https://pdm-project.org/) para gerenciar as dependências. 
```bash
pdm install
```

**3. Configure as Variáveis de Ambiente**

Copie o arquivo de exemplo `env.example` para um novo arquivo chamado `.env`.
```bash
cp .env.example .env
```

Agora, edite o arquivo `.env` com as suas configurações (banco de dados, chave secreta, credenciais de e-mail, etc.).

**4. Crie as Tabelas no Banco de Dados**

Execute o script `create_tables.py` para criar as tabelas necessárias no banco de dados que você configurou.
```bash
python create_tables.py
```

**5. Execute o Servidor**

Inicie o servidor de desenvolvimento com o Uvicorn.
```bash
uvicorn main:app --reload
```

A aplicação estará disponível em `http://127.0.0.1:8000`.

---

## API Endpoints

Abaixo estão os principais endpoints disponíveis na API. Para mais detalhes e para interagir com a API, acesse a documentação gerada automaticamente em `http://127.0.0.1:8000/docs`.

- `POST /auth/register`: Registra um novo usuário.
- `POST /auth/login`: Realiza o login e retorna os tokens de acesso e atualização.
- `POST /auth/token/refresh`: Gera um novo par de tokens a partir de um refresh token válido.
- `GET /auth/users/me`: Retorna os dados do usuário autenticado.
- `GET /auth/confirm-email/{token}`: Confirma o e-mail de um usuário a partir de um token.
- `POST /auth/forgot-password`: Inicia o fluxo de recuperação de senha.
- `POST /auth/reset-password`: Redefine a senha do usuário com um token válido.
