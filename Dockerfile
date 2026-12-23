FROM python:3.12-slim

WORKDIR /app

# Install system dependencies (make, git for setup scripts)
RUN apt-get update && apt-get install -y \
    make git curl \
    && rm -rf /var/lib/apt/lists/*

# Copy project files
COPY . .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Build data index and train the injection filter
# This takes ~1 hour on first build
RUN make setup && make build

# Expose Streamlit port
EXPOSE 8501

# Health check
HEALTHCHECK CMD curl --fail http://localhost:8501/_stcore/health || exit 1

# Run the app
CMD ["streamlit", "run", "app/main.py", "--server.port=8501", "--server.address=0.0.0.0"]
