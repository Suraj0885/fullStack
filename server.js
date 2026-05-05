require("dotenv").config();
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const fs = require("fs");

const connectDB = require("./db");
const User = require("./models/User");
const auth = require("./middleware");
const cloudinary = require("./cloudinary");

const app = express();
app.use(express.json());

connectDB();

const upload = multer({ dest: "uploads/" });


// ================= AUTH =================

// 1. Register
app.post("/api/auth/register", async (req, res) => {
   try {
     const { name, email, password } = req.body;
 
     const hashed = await bcrypt.hash(password, 10);
 
     const user = await User.create({
         name,
         email,
         password: hashed
     });
 
     res.json(user);
   } catch (error) {
        res.status(500).json({"err":error.message})
   }
});


// 2. Login
app.post("/api/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body;
    
        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ msg: "User not found" });
    
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ msg: "Wrong password" });
    
        const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);
    
        res.json({ token });
    } catch (error) {
            res.status(500).json({"err":error.message})

    }
});


// 3. Get Profile
app.get("/api/auth/me", auth, async (req, res) => {
    const user = await User.findById(req.user.id);
    res.json(user);
});


// ================= USER =================

// 4. Get All Users
app.get("/api/users", async (req, res) => {
   try {
     const users = await User.find();
     res.json(users);
   } catch (error) {
        res.status(500).json({"err":error.message})

   }
});

// 5. Get Single User
app.get("/api/users/:id", async (req, res) => {
    try {
        const user = await User.findById(req.params.id);
        res.json(user);
    } catch (error) {
            res.status(500).json({"err":error.message})

    }
});

// 6. Update User
app.put("/api/users", auth ,async (req, res) => {
    try {
        console.log(req.user);
        
        const user = await User.findByIdAndUpdate(
            req.user.id,
            req.body,
            { new: true }
        );
        res.json(user);
    } catch (error) {
            res.status(500).json({"err":error.message})

    }
});

// 7. Delete User
app.delete("/api/users/delete-profile",auth,async (req, res) => {
    
  try {
     const {email, password} = req.body
      const user = await User.findById(req.user.id)
  
      if(!user) res.status(400).json({"msg":"no user found"})
  
     const isCorrect = await bcrypt.compare(password, user.password)
  
     if(!isCorrect) res.status(401).json({"msg":"Invaild password"})
  
      const isDeleted = await User.findByIdAndDelete(req.user.id)
  
      res.json({ msg: "User deleted" });
  } catch (error) {
    res.status(500).json({"err":error.message})
  }
});



// 8. Upload Profile Image
app.post("/api/users/upload-profile", upload.single("image"),auth ,async (req, res) => {

    try {
        if (!req.file) return res.status(400).json({ msg: "No file uploaded" });

        const result = await cloudinary.uploader.upload(req.file.path);

        const user = await User.findByIdAndUpdate(
            req.user.id,
            { profileImage: result.secure_url },
            { new: true }
        );

        try {
            fs.unlinkSync(req.file.path);
        } catch (e) {
            console.warn("Failed to remove temp file:", e.message);
        }

        res.json({ imageUrl: result.secure_url, user });
    } catch (error) {
            res.status(500).json({"err":error.message})

    }
});


app.listen(5000, () => console.log("Server running on port 5000"));