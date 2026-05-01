#!/bin/bash
# Quick test script for Kafka streaming pipeline

echo "🚀 RiskFusion Kafka Pipeline Test"
echo "=================================="
echo ""

# Check if Kafka is running
echo "1️⃣  Checking Kafka..."
if docker ps | grep -q kafka; then
    echo "   ✅ Kafka is running"
else
    echo "   ❌ Kafka is not running"
    echo "   Starting Kafka..."
    docker-compose -f docker-compose-kafka.yml up -d
    echo "   Waiting 30 seconds for Kafka to start..."
    sleep 30
fi

# Create topic if not exists
echo ""
echo "2️⃣  Creating Kafka topic..."
docker exec kafka kafka-topics --create \
  --bootstrap-server localhost:9092 \
  --topic riskfusion-events \
  --partitions 3 \
  --replication-factor 1 \
  --if-not-exists 2>/dev/null

if [ $? -eq 0 ]; then
    echo "   ✅ Topic 'riskfusion-events' ready"
else
    echo "   ℹ️  Topic already exists"
fi

# Check Elasticsearch
echo ""
echo "3️⃣  Checking Elasticsearch..."
if curl -s http://localhost:9200 > /dev/null; then
    echo "   ✅ Elasticsearch is running"
else
    echo "   ❌ Elasticsearch is not running"
    echo "   Starting Elasticsearch..."
    docker-compose up -d elasticsearch
    echo "   Waiting 20 seconds for Elasticsearch..."
    sleep 20
fi

# Send test events
echo ""
echo "4️⃣  Sending test events to Kafka..."
cd backend
python -m app.kafka_producer --mode batch --count 10 2>/dev/null

if [ $? -eq 0 ]; then
    echo "   ✅ Sent 10 test events"
else
    echo "   ❌ Failed to send events"
    echo "   Make sure dependencies are installed: pip install -r requirements.txt"
    exit 1
fi

# Verify events in Kafka
echo ""
echo "5️⃣  Verifying events in Kafka..."
EVENT_COUNT=$(docker exec kafka kafka-console-consumer \
  --bootstrap-server localhost:9092 \
  --topic riskfusion-events \
  --from-beginning \
  --max-messages 1 \
  --timeout-ms 5000 2>/dev/null | wc -l)

if [ "$EVENT_COUNT" -gt 0 ]; then
    echo "   ✅ Events found in Kafka topic"
else
    echo "   ⚠️  No events found (may need to wait)"
fi

# Summary
echo ""
echo "=================================="
echo "✅ Pipeline Test Complete!"
echo ""
echo "Next steps:"
echo "1. Start consumer:  python -m app.kafka_consumer"
echo "2. Start producer:  python -m app.kafka_producer --mode stream --rate 10"
echo "3. View Kafka UI:   http://localhost:8080"
echo "4. View Dashboard:  http://localhost:5173"
echo ""
echo "Inject attack:"
echo "  python -m app.kafka_producer --mode attack --attack-type brute_force"
echo ""
