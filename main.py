import os
import json
import logging
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
import networkx as nx

# Import our custom modules
from schemas import IAMPolicy
from graph_engine import graph_engine

# --- CONFIGURATION ---
# Set up logging to see errors in the terminal
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="IAM Privilege Escalation Detector")

# Add CORS to prevent browser blocking (Safety feature)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- CORE API ENDPOINTS ---

@app.get("/")
def home():
    return {"message": "Cyberthon IAM Risk Engine is Running"}

@app.post("/ingest")
async def ingest_policy(file: UploadFile = File(...)):
    """
    Layer 1: Data Ingestion
    Uploads a JSON policy file, parses it, and builds the graph model.
    """
    try:
        content = await file.read()
        
        # DEBUG: Print what we received
        logger.info(f"Received file: {file.filename}")
        
        data = json.loads(content)
        policy = IAMPolicy(**data)
        
        # Build the graph using the engine
        graph_engine.build_graph(policy)
        
        stats = graph_engine.get_stats()
        logger.info(f"Graph built successfully: {stats}")
        
        return {
            "status": "success", 
            "message": "Graph built successfully",
            "stats": stats
        }
    except json.JSONDecodeError:
        logger.error("Invalid JSON format uploaded")
        raise HTTPException(status_code=400, detail="Invalid JSON file.")
    except Exception as e:
        logger.error(f"Ingestion failed: {str(e)}")
        # Returns a 500 error but with a clear message
        raise HTTPException(status_code=500, detail=f"Internal Server Error: {str(e)}")

@app.get("/analyze/escalation/{user_id}")
def analyze_escalation(user_id: str):
    """
    Layer 3: Analysis
    Checks if the specified user has a path to 'ROOT_ADMIN' (Total Compromise).
    """
    logger.info(f"Analyzing risk for user: {user_id}")
    
    path = graph_engine.find_escalation_path(user_id, "ROOT_ADMIN")
    
    if path:
        return {
            "risk_level": "CRITICAL",
            "status": "Vulnerable",
            "escalation_chain": path,
            "remediation": "Revoke the toxic permission identified in the final step of the chain."
        }
    else:
        return {
            "risk_level": "LOW",
            "status": "Secure",
            "message": "No privilege escalation path found to Root Admin."
        }

# --- VISUALIZATION ENDPOINTS ---

@app.get("/graph")
def get_full_graph():
    """
    Returns the graph structure for D3.js.
    """
    try:
        data = nx.node_link_data(graph_engine.G)
        return data
    except Exception as e:
        logger.error(f"Graph Export Error: {e}")
        return {"nodes": [], "links": []}

@app.get("/ui", response_class=HTMLResponse)
def serve_ui():
    """
    Layer 4: Frontend
    Serves the D3.js HTML interface.
    """
    try:
        # ROBUST PATH HANDLING:
        # This ensures we find index.html even if you run the server from a different folder
        current_dir = os.path.dirname(os.path.abspath(__file__))
        file_path = os.path.join(current_dir, "index.html")
        
        with open(file_path, "r", encoding="utf-8") as f:
            return f.read()
            
    except FileNotFoundError:
        logger.error(f"index.html not found at {file_path}")
        return """
        <h1>Error: index.html not found</h1>
        <p>Please ensure 'index.html' is in the same folder as 'main.py'.</p>
        """
    except Exception as e:
        logger.error(f"UI Error: {e}")
        return f"<h1>Internal Server Error</h1><p>{str(e)}</p>"