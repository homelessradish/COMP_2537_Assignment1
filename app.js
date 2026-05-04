require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const session = require("express-session");
const MongoStore = require("connect-mongo").default;
const Joi = require("joi");
const mongoSanitizer = require("mongo-sanitizer").default;

const app = express();
const PORT = process.env.PORT || 3000;
const saltRounds = 12;
const expireTime = 60 * 60 * 1000; // mins * secs * milli = hr

const mongodb_host = process.env.MONGODB_HOST;
const mongodb_user = process.env.MONGODB_USER;
const mongodb_password = process.env.MONGODB_PASSWORD;
const mongodb_user_database = process.env.MONGODB_USERS_DATABASE;
const mongodb_session_database = process.env.MONGODB_SESSION_DATABASE;
const mongodb_session_secret = process.env.MONGODB_SESSION_SECRET;
const node_session_secret = process.env.NODE_SESSION_SECRET;

const MongoClient = require("mongodb").MongoClient;
const atlasURI = `mongodb+srv://${mongodb_user}:${mongodb_password}@${mongodb_host}/`;
var database = new MongoClient(atlasURI, {});
const userCollection = database.db(mongodb_user_database).collection("users");

app.use(express.urlencoded({extended: false}));
app.use(express.json());

app.use(mongoSanitizer(
    {replaceWith: "_"}
));

var mongoStore = MongoStore.create({
    mongoUrl: `mongodb+srv://${mongodb_user}:${mongodb_password}@${mongodb_host}/${mongodb_session_database}`,
    crypto: {
        secret: mongodb_session_secret
    }
});

app.use(session({
    secret: node_session_secret,
    store: mongoStore,
    saveUninitialized: false,
    resave: true
}))

app.get("/", (req, res) => {
    var html;
    if (!req.session.authenticated) {
        html = `
        <a href="/signup">Sign up</a><br>
        <a href="/login">Log in</a>
        `;
    } else {
        var name = req.session.name;
        html = `
        Hello ${name}<br>
        <a href="/members">Go to Members Area</a><br>
        <a href="/logout">Log out</a>
        `;
    }
    res.send(html);
});

app.get("/signup", (req, res) => {
    var html = `
    Create user<br>
    <form action="/signupSubmit" method="post">
    <input name="name" type="text" placeholder="name"><br>
    <input name="email" type="email" placeholder="email"><br>
    <input name="password" type="password" placeholder="password"><br>
    <button>Submit</button>
    </form>
    `;
    res.send(html);
});

app.post("/signupSubmit", async (req, res) => {
    var name = req.body.name;
    var email = req.body.email;
    var password = req.body.password;

    if (name && email && password) {
        const schema = Joi.object(
            {
                name: Joi.string().alphanum().max(20).required(),
                email: Joi.string().email().required(),
                password: Joi.string().max(20).required()
            }
        );

        const validationResult = schema.validate({name, email, password});
        if (validationResult.error != null) {
            console.log(validationResult.error);
            res.redirect("/signup");
        } else {
            var hashedPassword = await bcrypt.hash(password, saltRounds);
            await userCollection.insertOne({"name": name, "email": email, "password": hashedPassword});
            req.session.authenticated = true;
            req.session.name = name;
            req.session.cookie.maxAge = expireTime;
            res.redirect("/members");
        }
    } else {
        var html = ``;
        if (!name) {
        html += `Name is required <br>`;
        }
        if (!email) {
            html += `Email is required <br>`;
        }
        if (!password) {
            html += `Password is required <br>`;
        }
        html += `<a href="/signup">Try Again</a>`;
        res.send(html);
    }
});

app.get('/login', (req,res) => {
    var html = `
    Log in<br>
    <form action="/loginSubmit" method="post"><br>
    <input name="email" type="email" placeholder="email"><br>
    <input name="password" type="password" placeholder="password"><br>
    <button>Submit</button>
    </form>
    `;
    res.send(html);
});

app.post("/loginSubmit", async (req, res) => {
    var email = req.body.email;
    var password = req.body.password;

	const schema = Joi.object(
        {
            email: Joi.string().email().required(),
            password: Joi.string().max(20).required()
        }
    );
	const validationResult = schema.validate({email, password});
	if (validationResult.error != null) {
        console.log(validationResult.error);
        res.redirect("/login");
        return;
	}

	const result = await userCollection.find({email: email}).toArray();

	if (result.length != 1) {
        var html = `
        Invalid email/password.<br>
        <a href="/login">Try Again</a>
        `;
		res.send(html);
		return;
	}

	if (await bcrypt.compare(password, result[0].password)) {
		req.session.authenticated = true;
		req.session.name = result[0].name;
		req.session.cookie.maxAge = expireTime;

		res.redirect("/members");
		return;
	} else {
		var html = `
        Invalid email/password.<br>
        <a href="/login">Try Again</a>
        `;
		res.send(html);
		return;
	}
});

app.get("/members", (req, res) => {
    if (!req.session.authenticated) {
        res.redirect("/login");
        return;
    } else {
        var name = req.session.name;
        var max = 3;
        var min = 1;
        var num = Math.floor(Math.random() * (max - min + 1)) + min;
        var html = `
        Hello ${name}<br>
        <img src="/cat${num}.jpg" style="width: 300px; height: 300px"><br>
        <a href="/logout">Log out</a>
        `;
        res.send(html);
        return;
    }
});

app.get("/logout", (req, res) => {
    req.session.destroy();
    var html = `
    You are logged out<br>
    <a href="/">Go back</a>
    `;
    res.send(html);
});

app.use(express.static(__dirname + "/public"));

app.use((req, res) => {
    res.status(404).send("Page not found - 404");
});

app.listen(PORT, () => {
    console.log(`Server is listening on port ${PORT}`);
});