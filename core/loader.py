import os

def load_plugins(folder="plugins"):
    plugins = []
    for file in os.listdir(folder):
        if file.endswith(".py") and not file.startswith("__"):
            plugins.append(file)
    return plugins
