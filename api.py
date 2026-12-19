#REST API LETS OTHER PROGRAM KNOW ABOUT ALERTS
#pound import statements to bring in the Flask framework and the jsonify function to convert Python objects to JSON
from flask import Flask, jsonify, render_template
import json 
app = Flask(__name__)

@app.route('/alerts')  # when the user goes to /alerts, call the get_alerts function
def get_alerts():
    alerts=[] #list to hold all the alerts
    with open("alerts.json") as f:# open the alerts.json file
        for line in f:  # for each line (one alert) in the file
            alerts.append(json.loads(line))  # JSON text -> Python dictionary, add to the list
    return jsonify(alerts)  # send the whole list back as JSON

@app.route("/") # when the user goes to /, call the home function
def home():  # the home page shows the dashboard straight away
    return render_template("dashboard.html")  # home page = the dashboard

@app.route("/dashboard")  # when the user goes to /dashboard, show the dashboard page
def dashboard():
    return render_template("dashboard.html")  # finds templates/dashboard.html and sends it to the browser


if __name__ == "__main__":  # run the API server if this file is run directly
    app.run(debug=True)  # start the server at http://127.0.0.1:5000