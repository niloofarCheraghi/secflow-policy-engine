FROM python:3.11-slim

WORKDIR /app

# کپی کردن لیست کتابخانه‌ها و نصب آن‌ها
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# کپی کردن کل کدهای پروژه
COPY . .

# باز کردن پورت داشبورد Streamlit
EXPOSE 8501

# اجرای رابط کاربری وب
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0"]