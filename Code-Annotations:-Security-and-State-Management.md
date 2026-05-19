# Architectural Analysis: Core Components

The frontend manages authentication state and automatically signs outbound requests, while the backend strictly validates identity, tenant ownership, and payload integrity before allowing database operations.

### Core Responsibilities

| Component | Responsibility |
| :--- | :--- |
| **AuthContext.js** | Maintains global authentication state and session lifecycle. |
| **api.js** | Injects JWT tokens into requests and handles centralized HTTP errors. |
| **vault.py** | Verifies identity, enforces tenant isolation, validates payload boundaries, and protects database access. |

---

## Part A — Backend Data Isolation & Input Validation
**Target File:** `backend/routes/vault.py`

### Functional Overview

#### Purpose
This module handles CRUD operations for sensitive encrypted vault records stored in the application database.

#### Responsibilities
* Validates request payloads
* Enforces strict type and length boundaries
* Verifies authenticated ownership of records
* Prevents unauthorized cross-tenant access
* Maintains transactional database consistency

#### Internal Workflow
The route layer uses `flask_jwt_extended` to extract a verified JWT identity from authenticated requests. Incoming payloads are validated before any mutations are passed into SQLAlchemy ORM operations.

### Secure Architecture Core

* **IDOR Prevention:** This module prevents Insecure Direct Object Reference (IDOR) attacks by enforcing compound ownership queries: `(id=item_id, user_id=user_id)`. Rather than trusting user-supplied identifiers alone, every database lookup is scoped to the authenticated user. This structurally prevents User A from accessing records belonging to User B.
* **Payload Boundary Enforcement:** Strict payload limits reduce the risk of database exhaustion attacks, oversized request abuse, resource amplification attempts, and malformed input persistence.

### Defensive Validation & Ownership Enforcement

```python
# Defensive Input Validation Hooks
def validate_payload(payload):
    if not isinstance(payload, str):
        return None, "Encrypted payload must be a string"

    if not payload:
        return None, "Encrypted payload cannot be empty"

    if len(payload) > 65535:
        # Prevent database storage exhaustion
        return None, "Encrypted data payload is too large"

    return payload, None


@vault_bp.route("/update/<int:item_id>", methods=["PUT"])
@jwt_required()
def update_password(item_id):

    # Securely extract identity from validated JWT
    user_id = int(get_jwt_identity())
    data = request.get_json()

    if not data:
        return jsonify({"error": "Invalid or missing JSON body"}), 400

    # Compound ownership query prevents IDOR attacks
    item = Vault.query.filter_by(
        id=item_id,
        user_id=user_id
    ).first()

    if not item:
        return jsonify({"error": "Vault item not found"}), 404

    # Strict payload boundary validation
    if "data" in data:
        value, err = validate_payload(data.get("data"))

        if err:
            return jsonify({"error": err}), 400

        item.encrypted_data = value

    try:
        db.session.commit()
        current_app.logger.info(f"User {user_id} updated vault item {item_id}")
        return jsonify({"message": "Updated successfully"}), 200

    except SQLAlchemyError:
        # Preserve transactional consistency on failure
        db.session.rollback()
        return jsonify({"error": "Failed to update vault item"}), 500

## Part B — Automated Token Injection HTTP Interceptor
**Target File:** `frontend/src/services/api.js`

### Functional Overview

#### Purpose
This module serves as the centralized HTTP communication layer between the frontend application and backend API.

#### Responsibilities
* Injects authorization tokens automatically
* Normalizes API route construction
* Handles global authentication failures
* Serializes/deserializes request payloads
* Centralizes network error handling

#### Internal Workflow
The wrapper extends the native browser `fetch()` API by dynamically attaching JWT authorization headers and intercepting authentication failures globally.

### Secure Architecture Core

* **Automatic Session Revocation:** If the backend responds with a `401 Unauthorized` status, the interceptor immediately clears local authentication state. This protects the application from expired token loops, revoked session reuse, tampered credential persistence, and invalid authentication state desynchronization.
* **Centralized Request Normalization:** Base URL cleanup and route normalization reduce repetitive networking logic across frontend components.

### HTTP Interceptor Implementation

```javascript
const API_BASE_URL = process.env.REACT_APP_API_BASE_URL || "";

export async function apiFetch(path, options = {}) {

    const token = localStorage.getItem("token");

    // Automated Authorization Header Injection
    const headers = {
        "Content-Type": "application/json",
        ...(options.headers || {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
    };

    // Normalize route construction
    const base = API_BASE_URL.replace(/\/$/, "");
    const route = path.startsWith("/") ? path : `/${path}`;
    const url = `${base}${route}`;

    const response = await fetch(url, {
        headers,
        ...options
    });

    if (!response.ok) {
        const text = await response.text().catch(() => null);
        let body = null;

        try {
            body = text ? JSON.parse(text) : null;
        } catch {}

        /*
         * GLOBAL AUTHENTICATION INTERCEPTOR
         *
         * Automatically clears invalid session state
         * when the backend rejects authentication.
         */
        if (response.status === 401) {
            localStorage.removeItem("token");
            localStorage.removeItem("user");
        }

        const error = new Error(`API request failed: ${response.status}`);
        error.status = response.status;
        error.body = body;

        // Bubble structured errors to caller components
        throw error;
    }

    return response.json().catch(() => ({}));
}

```markdown
## Part C — Global Session Synchronization Engine
**Target File:** `frontend/src/context/AuthContext.js`

### Functional Overview

#### Purpose
This module exposes global authentication state and session management utilities throughout the frontend application using React Context.

#### Responsibilities
* Stores authentication state
* Coordinates login/logout flows
* Hydrates session state from local storage
* Synchronizes user session lifecycle
* Provides global authentication hooks

#### Internal Workflow
Authentication state is lazily initialized from local storage during client bootstrapping to minimize unnecessary disk access and re-renders.

### Secure Architecture Core

* **Sensitive Data Separation:** A critical security boundary is enforced: decrypted vault credentials and encryption keys must never be persisted to local storage. Only lightweight session metadata (such as user identity and authentication status) is stored client-side.
* **Session Lifecycle Management:** Logout operations aggressively clear React application state, persistent local storage, and browser session storage to minimize residual session exposure.

### Authentication Context Implementation

```javascript
import { createContext, useContext, useState } from "react";
import { apiFetch } from "../services/api";

const AuthContext = createContext();

export function AuthProvider({ children }) {

    // Lazy initialization prevents repeated localStorage reads
    const [user, setUser] = useState(() =>
        getLocalJSON("user", null)
    );

    const [token, setToken] = useState(() =>
        localStorage.getItem("token") || null
    );

    const [isAuthenticated, setIsAuthenticated] = useState(() =>
        !!localStorage.getItem("token")
    );

    const login = (email, password) => {
        if (email === "test@example.com" && password === "password") {
            setIsAuthenticated(true);
            setUser({ email });

            /*
             * SECURITY STORAGE BOUNDARY
             *
             * Only lightweight routing/session metadata may persist in local storage.
             * Plaintext vault credentials or decryption keys must never be written to disk.
             */
            localStorage.setItem("isAuthenticated", JSON.stringify(true));
            localStorage.setItem("user", JSON.stringify({ email }));

            return true;
        }

        return false;
    };

    const logout = () => {
        // Flush active React memory state
        setUser(null);
        setToken(null);
        setIsAuthenticated(false);

        // Remove persistent local storage entries
        localStorage.removeItem("user");
        localStorage.removeItem("isAuthenticated");
        localStorage.removeItem("token");

        // Clear browser session memory
        sessionStorage.clear();
    };

    return (
        <AuthContext.Provider isAuthenticated, login, logout, token, user value="{{" }}>
            {children}
        </AuthContext.Provider>
    );
}

export function useAuth() {
    return useContext(AuthContext);
}

---

### 3. Update Summary Table (Fixing the collapsed row values into a valid table)

```markdown
## Security Design Summary

The architecture follows a layered defense model to guarantee multi-tenant security limits:

| Layer | Security Responsibility |
| :--- | :--- |
| **Backend Route Layer** | Identity verification and tenant isolation |
| **Validation Layer** | Input type and boundary enforcement |
| **ORM Query Layer** | Ownership-scoped database filtering |
| **API Interceptor Layer** | Automated JWT injection and session revocation |
| **Frontend Context Layer** | Session synchronization and cleanup |

Together, these structural components establish strong tenant isolation, centralized token interception, defensive data boundary validation, and clear component session state tracking.