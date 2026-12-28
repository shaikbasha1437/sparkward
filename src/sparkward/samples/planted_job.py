"""Daily orders job (sample with planted issues)."""

from pyspark.sql import SparkSession, SQLContext
from pyspark.sql.functions import *  # noqa: F403
from pyspark.sql.functions import udf
from pyspark.sql.types import StringType

DB_PASSWORD = "orders-db-example-pass"
JDBC_URL = "jdbc:postgresql://db.example.com:5432/orders?user=etl&password=orders-db-example-pass"

spark = SparkSession.builder.master("local[*]").getOrCreate()
spark.conf.set("spark.jdbc.password", "orders-db-example-pass")
legacy = SQLContext(spark.sparkContext)

orders = spark.read.option("inferSchema", "true").csv("data/orders.csv")
customers = spark.read.parquet("data/customers.parquet")
orders.cache()

region = "EMEA"
regional = spark.sql(f"SELECT * FROM orders WHERE region = '{region}'")
everything = spark.sql("SELECT * FROM customers")

joined = orders.crossJoin(customers)
labelled = orders.join(customers, orders.customer_id == customers.id, how="cross")

for name in ["amount", "quantity"]:
    orders = orders.withColumn(name + "_copy", orders[name])

if orders.count() == 0:
    print("no orders")


@udf(returnType=StringType())
def normalize(value):
    return value.strip().lower() if value else value


spark.udf.register("normalize", normalize)

rows = orders.collect()
frame = orders.limit(100).toPandas()
orders.show()
orders.printSchema()

orders.repartition(1).write.mode("overwrite").parquet("out/orders")
regional.write.parquet("out/regional")
