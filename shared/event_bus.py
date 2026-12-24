import json
import os
from typing import Dict, Any, Callable, List
from datetime import datetime

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False

class EventBus:
    """
    موتور انتشار و دریافت رویداد (Event-Driven Broker)
    پشتیبانی از Redis Pub/Sub با قابلیت Fallback خودکار در محیط توسعه بدون Docker.
    """
    def __init__(self, redis_url: str = None):
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.use_redis = False
        self.client = None
        self.event_history: List[Dict[str, Any]] = []
        self._local_subscribers: Dict[str, List[Callable]] = {}

        if REDIS_AVAILABLE:
            try:
                client = redis.from_url(self.redis_url, socket_connect_timeout=1)
                client.ping()
                self.client = client
                self.use_redis = True
                print("🟢 Connected to Redis Event Broker.")
            except Exception:
                print("🟡 Redis not running locally. Using local Event Bus simulation (exact same Pub/Sub flow).")

    def subscribe(self, channel: str, handler: Callable[[Dict[str, Any]], None]):
        """ثبت‌نام یک سرویس برای گوش دادن به یک رویداد خاص"""
        if channel not in self._local_subscribers:
            self._local_subscribers[channel] = []
        self._local_subscribers[channel].append(handler)

    def publish(self, channel: str, payload: Dict[str, Any]):
        """انتشار رویداد روی کانال مشخص"""
        event_envelope = {
            "channel": channel,
            "timestamp": datetime.utcnow().isoformat(),
            "payload": payload
        }
        self.event_history.append(event_envelope)

        if self.use_redis and self.client:
            self.client.publish(channel, json.dumps(event_envelope))
        else:
            # تحویل مستقیم رویداد به تمام سرویس‌های گوش‌دهنده در حالت شبیه‌سازی
            for handler in self._local_subscribers.get(channel, []):
                handler(event_envelope)