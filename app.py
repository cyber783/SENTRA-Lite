from flask import Flask
app = Flask(__name__)   # to create a web app

@app.route("/")     # when someone opens the home page ...
def home():
    return "SENTRA Lite is running!"    

if __name__ == "__main__":
    app.run(debug=True)     #debug=True is for development 