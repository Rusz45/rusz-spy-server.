const express = require("express");

const app = express();
const PORT = process.env.PORT || 3000;

app.get("/", (req, res) => {
  res.json({
    name: "Rusz Spy Server",
    status: "online",
    message: "Server berjalan normal"
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.listen(PORT, () => {
  console.log(`Rusz Spy Server berjalan di port ${PORT}`);
});
