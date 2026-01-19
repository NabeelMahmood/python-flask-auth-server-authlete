import os
from flask import Flask, request, redirect, session, Response
from dotenv import load_dotenv
import requests
import secrets

load_dotenv()

AUTHLETE_BASE_URL = os.getenv("AUTHLETE_BASE_URL")
API_KEY = os.getenv("AUTHLETE_API_KEY")
API_SECRET = os.getenv("AUTHLETE_API_SECRET")
# For Authlete V3, use access token if available
ACCESS_TOKEN = os.getenv("AUTHLETE_SERVICE_ACCESS_TOKEN")

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Required for session management

def authlete_post(path, data):
    """Make a POST request to Authlete API."""
    # For Authlete V3, include service API key in path
    url = f"{AUTHLETE_BASE_URL}/api/{API_KEY}{path}"
    
    # Headers for JSON content
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json"
    }
    
    auth = None
    # Use Bearer token auth for V3 if available, otherwise fallback to Basic Auth
    if ACCESS_TOKEN:
        headers["Authorization"] = f"Bearer {ACCESS_TOKEN}"
    elif API_KEY and API_SECRET:
        auth = (API_KEY, API_SECRET)
    
    try:
        res = requests.post(url, json=data, headers=headers, auth=auth)
    except Exception as e:
        return {
            "error": True,
            "action": "API_ERROR",
            "message": str(e)
        }
    
    # Return error details for debugging
    if not res.ok:
        error_info = {
            "error": True,
            "status_code": res.status_code,
            "url": url,
            "response": res.text,
            "action": "API_ERROR"
        }
        print(f"Authlete API Error: {res.status_code}")
        print(f"URL: {url}")
        print(f"Response: {res.text}")
        return error_info
    
    return res.json()

# User database with rich user entities (matching Java reference)
USERS = {
    "john": {
        "password": "john",
        "subject": "1001",
        "name": "John Smith",
        "given_name": "John",
        "family_name": "Smith",
        "email": "john@example.com",
        "email_verified": True,
        "phone_number": "+1 (425) 555-1212",
        "address": {"country": "USA"}
    },
    "jane": {
        "password": "jane",
        "subject": "1002",
        "name": "Jane Smith",
        "given_name": "Jane",
        "family_name": "Smith",
        "email": "jane@example.com",
        "email_verified": True,
        "phone_number": "+56 (2) 687 2400",
        "address": {"country": "Chile"}
    },
    "alice": {
        "password": "alice",
        "subject": "1003",
        "name": "Alice Johnson",
        "given_name": "Alice",
        "family_name": "Johnson",
        "email": "alice@example.com",
        "email_verified": True,
        "address": {"country": "UK"}
    }
}

def get_user_by_credentials(login_id, password):
    """Get user by login credentials."""
    user = USERS.get(login_id)
    if user and user.get("password") == password:
        return user
    return None

def get_user_by_subject(subject):
    """Get user by subject."""
    for user in USERS.values():
        if user.get("subject") == subject:
            return user
    return None


@app.route("/api/authorization", methods=["GET", "POST"])
def authorization():
    """
    Authorization endpoint.
    Handles OAuth 2.0 authorization requests.
    """
    # Get parameters from query string (GET) or form (POST)
    if request.method == "GET":
        params = request.query_string.decode()
    else:
        params = "&".join([f"{k}={v}" for k, v in request.form.items()])

    result = authlete_post(
        "/auth/authorization",
        {"parameters": params}
    )

    action = result.get("action")

    # Handle API errors (for debugging)
    if action == "API_ERROR":
        return Response(
            f"""
            <html>
            <head><title>Authlete API Error</title></head>
            <body>
                <h1>Authlete API Error</h1>
                <p><strong>Status Code:</strong> {result.get('status_code')}</p>
                <p><strong>URL:</strong> {result.get('url')}</p>
                <h3>Response:</h3>
                <pre>{result.get('response')}</pre>
            </body>
            </html>
            """,
            status=500,
            content_type="text/html"
        )

    if action == "INTERNAL_SERVER_ERROR":
        return Response(
            result.get("responseContent", "Internal Server Error"),
            status=500,
            content_type="text/html"
        )

    if action == "BAD_REQUEST":
        return Response(
            result.get("responseContent", "Bad Request"),
            status=400,
            content_type="text/html"
        )

    if action == "LOCATION":
        # Redirect directly (e.g., error or consent not needed)
        return redirect(result["responseContent"])

    if action == "FORM":
        # Return form post response
        return Response(
            result["responseContent"],
            status=200,
            content_type="text/html"
        )

    if action == "INTERACTION":
        # Store authorization data in session
        ticket = result["ticket"]
        session["ticket"] = ticket
        session["client"] = result.get("client", {})
        session["scopes"] = result.get("scopes", [])
        
        client = result.get("client", {})
        client_name = client.get("clientName", "Unknown Client")
        scopes = result.get("scopes", [])
        
        # Build scope list HTML
        scope_items = ""
        for scope in scopes:
            scope_name = scope.get("name", "") if isinstance(scope, dict) else scope
            scope_desc = scope.get("description", scope_name) if isinstance(scope, dict) else scope
            scope_items += f"<li><strong>{scope_name}</strong>: {scope_desc}</li>"
        
        # Show authorization page with login form
        return f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Authorization</title>
            <style>
                body {{ font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }}
                .client-info {{ background: #f5f5f5; padding: 15px; border-radius: 5px; margin-bottom: 20px; }}
                .scopes {{ margin: 20px 0; }}
                .scopes ul {{ list-style-type: none; padding: 0; }}
                .scopes li {{ padding: 8px; background: #e8f4e8; margin: 5px 0; border-radius: 3px; }}
                form {{ background: #fff; padding: 20px; border: 1px solid #ddd; border-radius: 5px; }}
                input[type="text"], input[type="password"] {{ width: 100%; padding: 10px; margin: 5px 0 15px; border: 1px solid #ddd; border-radius: 3px; }}
                button {{ padding: 10px 20px; margin: 5px; cursor: pointer; border: none; border-radius: 3px; }}
                .btn-authorize {{ background: #4CAF50; color: white; }}
                .btn-deny {{ background: #f44336; color: white; }}
                label {{ font-weight: bold; }}
            </style>
        </head>
        <body>
            <h2>Authorization Request</h2>
            
            <div class="client-info">
                <strong>{client_name}</strong> is requesting access to your account.
            </div>
            
            <div class="scopes">
                <h4>Requested permissions:</h4>
                <ul>
                    {scope_items if scope_items else "<li>Basic access</li>"}
                </ul>
            </div>
            
            <form method="post" action="/api/authorization/decision">
                <input type="hidden" name="ticket" value="{ticket}">
                
                <label>Username:</label>
                <input type="text" name="loginId" required>
                
                <label>Password:</label>
                <input type="password" name="password" required>
                
                <div style="margin-top: 20px;">
                    <button type="submit" name="authorized" value="true" class="btn-authorize">Authorize</button>
                    <button type="submit" name="denied" value="true" class="btn-deny">Deny</button>
                </div>
            </form>
        </body>
        </html>
        """

    if action == "NO_INTERACTION":
        # No interaction needed, issue authorization response directly
        return Response(
            result.get("responseContent", ""),
            status=200,
            content_type="application/json"
        )

    return Response(f"Unhandled action: {action}", status=400)


@app.post("/api/authorization/decision")
def authorization_decision():
    """
    Authorization decision endpoint.
    Processes the end-user's decision (approve/deny) from the authorization page.
    """
    login_id = request.form.get("loginId")
    password = request.form.get("password")
    ticket = request.form.get("ticket") or session.get("ticket")
    authorized = request.form.get("authorized")
    denied = request.form.get("denied")

    # If user denied the request
    if denied:
        result = authlete_post(
            "/auth/authorization/fail",
            {
                "ticket": ticket,
                "reason": "DENIED"
            }
        )
        return redirect(result.get("responseContent", "/"))

    # Validate credentials
    user = get_user_by_credentials(login_id, password)
    if not user:
        return Response(
            """
            <html>
            <body>
                <h3>Invalid credentials</h3>
                <p>Please <a href="javascript:history.back()">go back</a> and try again.</p>
            </body>
            </html>
            """,
            status=401,
            content_type="text/html"
        )

    # Store authenticated user in session
    session["user"] = user
    session["loginId"] = login_id

    # Issue authorization response
    result = authlete_post(
        "/auth/authorization/issue",
        {
            "ticket": ticket,
            "subject": user["subject"]
        }
    )

    action = result.get("action")

    if action == "LOCATION":
        return redirect(result["responseContent"])

    if action == "FORM":
        return Response(
            result["responseContent"],
            status=200,
            content_type="text/html"
        )

    if action == "INTERNAL_SERVER_ERROR":
        return Response(
            result.get("responseContent", "Internal Server Error"),
            status=500
        )

    if action == "BAD_REQUEST":
        return Response(
            result.get("responseContent", "Bad Request"),
            status=400
        )

    return redirect(result.get("responseContent", "/"))


@app.post("/api/token")
def token():
    """
    Token endpoint.
    Handles OAuth 2.0 token requests.
    """
    # Get parameters from form data
    params = request.form.to_dict()
    
    # Get Authorization header for client authentication
    auth_header = request.headers.get("Authorization", "")
    
    # Default values for testing
    CLIENT_ID = "3210840066"
    CLIENT_SECRET = "mfsAHQFaz6Bel8xTsOXvdcC36_O9HkjP4kdqFpcsObleEDCAen3THr_mPZknwlpDIOj5kowwOBKbz7rv_6Cq2A"
    REDIRECT_URI = "http://localhost:8080/callback"
    SCOPE = "email offline_access openid profile"

    # Try to extract credentials from Basic Auth header
    basic_client_id = None
    basic_client_secret = None
    if auth_header.lower().startswith("basic "):
        try:
            import base64
            encoded = auth_header[6:]
            decoded = base64.b64decode(encoded).decode("utf-8")
            basic_client_id, basic_client_secret = decoded.split(":", 1)
        except Exception as e:
            print(f"Error decoding Basic Auth: {e}")

    # Priority: 1. Form data, 2. Basic Auth header, 3. Hardcoded defaults
    client_id = params.get("client_id") or basic_client_id or CLIENT_ID
    client_secret = params.get("client_secret") or basic_client_secret or CLIENT_SECRET
    
    # Ensure default values are in the parameters string for Authlete if missing
    if "client_id" not in params:
        params["client_id"] = client_id
    if "redirect_uri" not in params:
        params["redirect_uri"] = REDIRECT_URI
    if "scope" not in params:
        params["scope"] = SCOPE
    if "grant_type" not in params:
        params["grant_type"] = "authorization_code"

    result = authlete_post(
        "/auth/token",
        {
            "parameters": "&".join([f"{k}={v}" for k, v in params.items()]),
            "clientId": client_id,
            "clientSecret": client_secret,
            "authorization": auth_header
        }
    )

    action = result.get("action")

    if action == "OK":
        return Response(
            result["responseContent"],
            status=200,
            content_type="application/json"
        )

    if action == "BAD_REQUEST":
        return Response(
            result.get("responseContent", '{"error":"invalid_request"}'),
            status=400,
            content_type="application/json"
        )

    if action == "UNAUTHORIZED":
        return Response(
            result.get("responseContent", '{"error":"invalid_client"}'),
            status=401,
            content_type="application/json",
            headers={"WWW-Authenticate": 'Basic realm="token"'}
        )

    if action == "INTERNAL_SERVER_ERROR":
        return Response(
            result.get("responseContent", '{"error":"server_error"}'),
            status=500,
            content_type="application/json"
        )

    return Response(
        result.get("responseContent", '{"error":"server_error"}'),
        status=400,
        content_type="application/json"
    )


@app.route("/callback")
def callback():
    """
    Test callback endpoint.
    This simulates a client application receiving the authorization code
    and exchanging it for tokens.
    """
    code = request.args.get("code")
    error = request.args.get("error")
    error_description = request.args.get("error_description")
    iss = request.args.get("iss")
    
    if error:
        return f"""
        <!DOCTYPE html>
        <html>
        <head><title>Authorization Error</title></head>
        <body>
            <h1>Authorization Failed</h1>
            <p><strong>Error:</strong> {error}</p>
            <p><strong>Description:</strong> {error_description}</p>
            <a href="/">Back to Home</a>
        </body>
        </html>
        """
    
    if not code:
        return "No authorization code received", 400
    
    # Get client credentials from Authlete console
    # For testing, we'll show the code and provide a form to exchange it
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Authorization Code Received</title>
        <style>
            body {{ font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }}
            .success {{ background: #d4edda; border: 1px solid #c3e6cb; padding: 20px; border-radius: 5px; }}
            .code {{ background: #f8f9fa; padding: 10px; border-radius: 3px; font-family: monospace; word-break: break-all; }}
            form {{ background: #f5f5f5; padding: 20px; border-radius: 5px; margin-top: 20px; }}
            input {{ width: 100%; padding: 10px; margin: 5px 0 15px; border: 1px solid #ddd; border-radius: 3px; }}
            button {{ background: #007bff; color: white; padding: 10px 20px; border: none; border-radius: 3px; cursor: pointer; }}
            label {{ font-weight: bold; }}
        </style>
    </head>
    <body>
        <h1>✅ Authorization Successful!</h1>
        
        <div class="success">
            <h3>Authorization Code Received</h3>
            <div class="code">{code}</div>
            <p><small>Issuer: {iss}</small></p>
        </div>
        
        <h3>Exchange Code for Tokens</h3>
        <p>Enter your client credentials to exchange the authorization code for access tokens:</p>
        
        <form action="/callback/exchange" method="post">
            <input type="hidden" name="code" value="{code}">
            
            <label>Client ID:</label>
            <input type="text" name="client_id" value="3210840066" required>
            
            <label>Client Secret:</label>
            <input type="text" name="client_secret" value="mfsAHQFaz6Bel8xTsOXvdcC36_O9HkjP4kdqFpcsObleEDCAen3THr_mPZknwlpDIOj5kowwOBKbz7rv_6Cq2A" required>
            
            <label>Scope:</label>
            <input type="text" name="scope" value="email offline_access openid profile">
            
            <label>Client Assertion Type:</label>
            <input type="text" name="client_assertion_type" value="urn:ietf:params:oauth:client-assertion-type:jwt-bearer">
            
            <label>Redirect URI:</label>
            <input type="text" name="redirect_uri" value="http://localhost:8080/callback" required>
            
            <button type="submit">Get Access Token</button>
        </form>
        
        <p><a href="/">Back to Home</a></p>
    </body>
    </html>
    """


@app.route("/callback/exchange", methods=["POST"])
def callback_exchange():
    """Exchange authorization code for tokens."""
    code = request.form.get("code")
    client_id = request.form.get("client_id")
    client_secret = request.form.get("client_secret")
    client_assertion_type = request.form.get("client_assertion_type")
    client_assertion = request.form.get("client_assertion")
    redirect_uri = request.form.get("redirect_uri")
    
    # Make token request
    # Build token parameters
    token_params = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri
    }
    
    # Include client_id if not using client_assertion
    if client_id and not client_assertion:
        token_params["client_id"] = client_id

    # Include client_assertion parameters if present
    if client_assertion_type:
        token_params["client_assertion_type"] = client_assertion_type
    if client_assertion:
        token_params["client_assertion"] = client_assertion
    
    # Build Authlete request
    authlete_request = {
        "parameters": "&".join([f"{k}={v}" for k, v in token_params.items() if v])
    }
    
    # Include client credentials if provided (for client_secret_post/basic)
    if client_id:
        authlete_request["clientId"] = client_id
    if client_secret:
        authlete_request["clientSecret"] = client_secret
        
    result = authlete_post("/auth/token", authlete_request)
    
    action = result.get("action")
    
    if action == "API_ERROR":
        return f"""
        <html>
        <head><title>Token Error</title></head>
        <body>
            <h1>Token Exchange Failed</h1>
            <p><strong>Status:</strong> {result.get('status_code')}</p>
            <pre>{result.get('response')}</pre>
            <a href="/">Back to Home</a>
        </body>
        </html>
        """
    
    if action == "OK":
        import json
        token_response = result.get("responseContent", "{}")
        try:
            tokens = json.loads(token_response)
            formatted = json.dumps(tokens, indent=2)
        except:
            formatted = token_response
        
        return f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Tokens Received</title>
            <style>
                body {{ font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }}
                .success {{ background: #d4edda; border: 1px solid #c3e6cb; padding: 20px; border-radius: 5px; }}
                pre {{ background: #f8f9fa; padding: 15px; border-radius: 5px; overflow-x: auto; }}
            </style>
        </head>
        <body>
            <h1>🎉 Token Exchange Successful!</h1>
            <div class="success">
                <h3>Tokens Received:</h3>
                <pre>{formatted}</pre>
            </div>
            
            <p><strong>Verify your JWT:</strong> <a href="https://kjur.github.io/jsrsasign/tool/tool_jwtveri.html" target="_blank">https://kjur.github.io/jsrsasign/tool/tool_jwtveri.html</a></p>

            <p><a href="/">Back to Home</a></p>
        </body>
        </html>
        """
    
    return f"""
    <html>
    <head><title>Token Error</title></head>
    <body>
        <h1>Token Exchange Failed</h1>
        <p><strong>Action:</strong> {action}</p>
        <pre>{result.get('responseContent', 'No response')}</pre>
        <a href="/">Back to Home</a>
    </body>
    </html>
    """


@app.route("/api/userinfo", methods=["GET", "POST"])
def userinfo():
    """UserInfo endpoint."""
    auth_header = request.headers.get("Authorization", "")
    access_token = None
    
    if auth_header.lower().startswith("bearer "):
        access_token = auth_header[7:]
    elif "access_token" in request.args:
        access_token = request.args.get("access_token")
    elif "access_token" in request.form:
        access_token = request.form.get("access_token")
        
    if not access_token:
        return Response('{"error":"invalid_request","error_description":"Access token missing"}', 
                        status=400, content_type="application/json")
        
    result = authlete_post("/auth/userinfo", {"token": access_token})
    
    print(f"--- UserInfo Debug ---")
    print(f"Authlete Result: {result}")
    
    action = result.get("action")
    if action == "OK":
        return Response(result.get("responseContent"), content_type="application/json")
    
    if action == "UNAUTHORIZED":
        return Response(result.get("responseContent", ""), status=401, content_type="application/json")
        
    if action == "INTERNAL_SERVER_ERROR":
        return Response(result.get("responseContent", '{"error":"server_error"}'), status=500, content_type="application/json")
        
    return Response(
        result.get("responseContent", '{"error":"invalid_token"}'),
        status=400,
        content_type="application/json"
    )


@app.route("/")
def home():
    """Home page."""
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>OAuth 2.0 Authorization Server</title>
        <style>
            body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
            h1 { color: #333; }
            .endpoints { background: #f5f5f5; padding: 20px; border-radius: 5px; }
            .endpoints li { padding: 5px 0; }
            code { background: #e0e0e0; padding: 2px 6px; border-radius: 3px; }
            .note { font-style: italic; color: #666; margin-top: 10px; }
        </style>
    </head>
    <body>
        <h1>OAuth 2.0 Authorization Server</h1>
        <p>This server implements OAuth 2.0 and OpenID Connect using Authlete as a backend.</p>
        
        <div class="endpoints">
            <h3>Available Endpoints:</h3>
            <ul>
                <li><code>GET/POST /api/authorization</code> - Authorization Endpoint</li>
                <li><code>POST /api/authorization/decision</code> - Authorization Decision</li>
                <li><code>POST /api/token</code> - Token Endpoint</li>
                <li><code>GET/POST /api/userinfo</code> - UserInfo Endpoint</li>
                <li><code>GET /callback</code> - Test Callback (for testing token exchange)</li>
            </ul>
        </div>
        
                
        <p class="note"> http://localhost:8080/api/authorization?client_id=3210840066&response_type=code&scope=openid&redirect_uri=http://localhost:8080/callback </p>

        <h3>Test Users:</h3>
        <ul>
            <li><strong>john</strong> / john</li>
            <li><strong>jane</strong> / jane</li>
            <li><strong>alice</strong> / alice</li>
        </ul>
    </body>
    </html>
    """


if __name__ == "__main__":
    port = int(os.getenv("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=True)

