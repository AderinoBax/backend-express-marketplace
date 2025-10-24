const express = require('express');

const app = express();

const port = process.env.PORT || 3000;

app.use((req, res, next) => {
  console.log(`Menerima request: ${req.method} ${req.url}`);
  next(); 
});

app.get('/', (req, res) => {
  res.send('Halo Dunia dari Express.js!');
});

app.get('/api/data', (req, res) => {
  res.json({
    message: 'Ini adalah respons JSON',
    timestamp: new Date(),
    status: 200
  });
});

app.listen(port, () => {
  console.log(`Server berjalan di http://localhost:${port}`);
});
