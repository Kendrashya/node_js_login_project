const router = require("express").Router();
const auth = require("../middlewares/auth.middleware");
const controller = require("../controllers/auth.controller");

router.post("/register", controller.register);
router.post("/login", controller.login);
router.post("/refresh-token", controller.refreshToken);

router.post("/forgot-password", controller.forgotPassword);
router.post("/reset-password/:token", controller.resetPassword);

// Example protected route
router.get("/profile", auth, (req, res) => {
  res.json({ message: "Protected route", user: req.user });
});

module.exports = router;
