from app import create_app

# Instantiate the app using your factory function. This will set up the Flask application, bind the extensions, and register the routes.
app = create_app()

if __name__ == '__main__':
    # Run the server in debug mode on port 5000. In production, you would want to disable debug mode and use a proper WSGI server.
    app.run(debug=True, port=5000)