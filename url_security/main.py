import os
import time
import requests
import logging
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from dotenv import load_dotenv

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()
URLSCAN_KEY = os.getenv("URLSCAN_KEY")

# Validate API key with better error message
if not URLSCAN_KEY:
    print("ERROR: URLSCAN_KEY environment variable is not set!")
    print("Please check:")
    print("1. .env file exists in the current directory")
    print("2. .env file contains: URLSCAN_KEY=your_api_key_here")
    print("3. No spaces around the = sign")
    print(f"Current working directory: {os.getcwd()}")
    print(f".env file exists: {os.path.exists('.env')}")
    if os.path.exists('.env'):
        with open('.env', 'r') as f:
            print(f".env file content: '{f.read()}'")
    raise ValueError("URLSCAN_KEY environment variable is required")

HEADERS = {"API-Key": URLSCAN_KEY, "Content-Type": "application/json"}

app = FastAPI(title="URLScan Security Checker", version="1.0.0")

# Add CORS middleware to allow frontend requests
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify your frontend domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic models for request/response validation
class URLRequest(BaseModel):
    url: HttpUrl

class URLResponse(BaseModel):
    url: str
    score: int
    malicious: bool
    screenshot: str
    server: str
    asnname: str
    country: str

def submit_url(url: str) -> str:
    """Submit URL to URLScan.io for scanning"""
    try:
        logger.info(f"Submitting URL for scan: {url}")
        response = requests.post(
            "https://urlscan.io/api/v1/scan/", 
            headers=HEADERS, 
            json={"url": url, "public": "on"},
            timeout=30
        )
        
        logger.info(f"URLScan submission response: {response.status_code}")
        
        if response.status_code == 429:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Please try again later.")
        
        if response.status_code == 401:
            raise HTTPException(status_code=401, detail="Invalid API key")
            
        response.raise_for_status()
        
        result = response.json()
        logger.info(f"URLScan submission result: {result}")
        
        uuid = result.get("uuid")
        if not uuid:
            raise HTTPException(status_code=500, detail="No UUID returned from URLScan API")
        
        return uuid
        
    except requests.RequestException as e:
        logger.error(f"URLScan API submission error: {str(e)}")
        if hasattr(e, 'response') and e.response is not None:
            logger.error(f"Response status: {e.response.status_code}")
            logger.error(f"Response body: {e.response.text}")
        raise HTTPException(status_code=500, detail=f"URLScan API submission error: {str(e)}")

def get_result(uuid: str) -> dict:
    """Get scan result from URLScan.io"""
    try:
        response = requests.get(
            f"https://urlscan.io/api/v1/result/{uuid}/",
            timeout=30
        )
        
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            return None  # Scan still processing
        else:
            response.raise_for_status()
            
    except requests.RequestException as e:
        raise HTTPException(status_code=500, detail=f"URLScan API result error: {str(e)}")

def wait_for_result(uuid: str, max_attempts: int = 15, wait_time: int = 3) -> dict:
    """Poll for scan results with retry logic"""
    for attempt in range(max_attempts):
        result = get_result(uuid)
        if result:
            return result
        
        if attempt < max_attempts - 1:  # Don't sleep on last attempt
            time.sleep(wait_time)
    
    raise HTTPException(
        status_code=408, 
        detail="Scan timeout: Results not ready after maximum wait time"
    )

@app.post("/check-url", response_model=URLResponse)
def check_url(payload: URLRequest):
    """
    Check a URL for security threats using URLScan.io
    
    - **url**: The URL to scan (must be a valid HTTP/HTTPS URL)
    """
    url = str(payload.url)
    logger.info(f"Received URL scan request: {url}")
    
    try:
        # Submit URL for scanning
        uuid = submit_url(url)
        logger.info(f"Got UUID: {uuid}")
        
        # Wait for results with polling
        result = wait_for_result(uuid)
        logger.info(f"Got scan result for UUID: {uuid}")
        
        # Extract relevant information
        verdict = result.get("verdicts", {}).get("overall", {})
        page = result.get("page", {})
        
        response_data = URLResponse(
            url=url,
            score=verdict.get("score", 0),
            malicious=verdict.get("malicious", False),
            screenshot=result.get("screenshot", ""),
            server=page.get("server", "Unknown"),
            asnname=page.get("asnname", "Unknown"),
            country=page.get("country", "Unknown")
        )
        
        logger.info(f"Returning response: {response_data}")
        return response_data
        
    except HTTPException:
        # Re-raise HTTP exceptions as-is
        raise
    except Exception as e:
        # Catch any unexpected errors
        logger.error(f"Unexpected error: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Unexpected error: {str(e)}")

@app.get("/")
def read_root():
    """Health check endpoint"""
    return {"message": "URLScan Security Checker API is running"}

@app.get("/health")
def health_check():
    """Detailed health check"""
    return {
        "status": "healthy",
        "service": "URLScan Security Checker",
        "api_key_configured": bool(URLSCAN_KEY)
    }