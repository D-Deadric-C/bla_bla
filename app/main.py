from fastapi import FastAPI
app = FastAPI(title="My first API")
@app.get("/")
def home():
    print("fuckyou")
    return {"message" : "hello"}

from app.routers import auth
app.include_router(auth.router)
