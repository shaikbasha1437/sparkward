"""Daily orders job (clean sample)."""

import os

from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from pyspark.sql.types import DoubleType, StringType, StructField, StructType

ORDER_SCHEMA = StructType(
    [
        StructField("order_id", StringType(), False),
        StructField("customer_id", StringType(), False),
        StructField("region", StringType(), True),
        StructField("amount", DoubleType(), True),
    ]
)


def main() -> None:
    spark = SparkSession.builder.appName("orders-daily").getOrCreate()
    try:
        password = os.environ["ORDERS_DB_PASSWORD"]
        orders = spark.read.schema(ORDER_SCHEMA).csv("data/orders.csv")
        customers = spark.read.parquet("data/customers.parquet")

        enriched = orders.join(customers, "customer_id", "left").select(
            "order_id", "customer_id", "region", "amount", F.upper("region").alias("region_code")
        )
        enriched.cache()

        if enriched.isEmpty():
            print("no orders")
        else:
            sample = enriched.limit(20).collect()
            print(len(sample), len(password) > 0)
            enriched.write.mode("overwrite").partitionBy("region").parquet("out/orders")

        enriched.unpersist()
        spark.sql(
            "SELECT region, SUM(amount) AS total FROM orders WHERE region = :region GROUP BY region",
            args={"region": "EMEA"},
        ).write.mode("overwrite").parquet("out/region_totals")
    finally:
        spark.stop()


if __name__ == "__main__":
    main()
